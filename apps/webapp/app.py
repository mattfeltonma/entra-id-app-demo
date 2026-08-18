##########
########## Load libraries
##########

# Normal shit
import os
import requests
import json
import base64
from dotenv import load_dotenv

# MS authentication library
import msal

# Tracing shit
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanProcessor
from opentelemetry.sdk.resources import Resource
from azure.monitor.opentelemetry.exporter import AzureMonitorTraceExporter
from opentelemetry.instrumentation.flask import FlaskInstrumentor
from opentelemetry.instrumentation.requests import RequestsInstrumentor

# Logging shit
import logging
from opentelemetry._logs import set_logger_provider
from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
from azure.monitor.opentelemetry.exporter import AzureMonitorLogExporter
from opentelemetry.instrumentation.flask import FlaskInstrumentor
from opentelemetry.instrumentation.requests import RequestsInstrumentor

# Flask stuff
from flask import Flask, redirect, url_for, session, render_template, request, Response, stream_with_context, has_request_context
from flask_session import Session

##########
########## Setup environment variables
##########

# Load environment variables from .env file
load_dotenv( ".env", override=True)

if os.getenv("USE_PROXY", "false").lower() == "true":
    load_dotenv(".proxy")

# Entra ID configuration from environment variables
CLIENT_ID = os.getenv("AZURE_CLIENT_ID")
CLIENT_SECRET = os.getenv("AZURE_CLIENT_SECRET")
TENANT_ID = os.getenv("AZURE_TENANT_ID")
AUTHORITY = f"https://login.microsoftonline.com/{TENANT_ID}"
REDIRECT_URI=f"{os.getenv('FRONTEND_URI')}/callback"
FRONTEND_URI=os.getenv("FRONTEND_URI")
FRONTEND_PORT=int(os.getenv("FRONTEND_PORT", 8100))
BACKEND_APP_ID=os.getenv("BACKEND_APP_ID", "placeholder")
BACKEND_URL=os.getenv("BACKEND_URL", "placeholder")

# The default scopes to request from the user
SCOPES= [
    "User.Read"]

# Allow list of internal routes that /login and /callback are permitted to redirect to via the
# return_to query parameter. Prevents an asshole attacker from an open-redirect vulnerability where
# a link like /login?return_to=https://badstuff.com to redirect users after authN.
ALLOWED_RETURN_TO_PATHS = {"/", "/story", "/chat", "/profile", "/groups", "/tokens", "/token-debug"}

# Cap on concurrent in-flight login attempts (e.g. multiple tabs) stored in the session at
# once. Abandoned/incomplete logins are only cleaned up in /callback, so without a cap the
# auth_flows dict (which holds PKCE code_verifiers) could grow unbounded in a long-lived
# session. Oldest entries are evicted first once this limit is exceeded.
MAX_AUTH_FLOWS = 5

##########
########## Models
##########

# Custom class that applies the user's Entra ID object id as a span attribute enduser.id to each span created 
# to allow you to trace a user's path through the app
# https://learn.microsoft.com/en-us/azure/azure-monitor/app/opentelemetry-filter?tabs=python#filter-telemetry-using-span-processors
class SpanEnrichingProcessor(SpanProcessor):
    def on_start(self, span, parent_context=None):
        if has_request_context() and "user" in session:
            span.set_attribute("enduser.id", session["user"].get("oid", ""))

    def on_end(self, span):
        pass

    def shutdown(self):
        pass

    def force_flush(self, timeout_millis=30000):
        return True

##########
########## Setup logging
##########

# Configure the name of the service for OpenTelemetery
resource = Resource.create({"service.name": "entra-demo-frontend"})

# Configure a logging provider
logger_provider = LoggerProvider(resource=resource)
set_logger_provider(logger_provider)

# Setup an exporter to standard output for logs
log_exporter = AzureMonitorLogExporter()
logger_provider.add_log_record_processor(BatchLogRecordProcessor(log_exporter))

# Create a handler for logging
handler = LoggingHandler(level=logging.NOTSET, logger_provider=logger_provider)
logging.getLogger().addHandler(handler)

# Also log to standard output in addition to App Insights
console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
logging.getLogger().addHandler(console_handler)

logging.getLogger().setLevel(logging.INFO)

# Reduce noise from app insights by setting these loggers related to App Insights to WARNING
logging.getLogger("azure.core.pipeline.policies.http_logging_policy").setLevel(logging.WARNING)
logging.getLogger("azure.monitor.opentelemetry.exporter.export").setLevel(logging.WARNING)

##########
########## Setup tracing
##########

# Configure a tracing provider
trace.set_tracer_provider(TracerProvider(resource=resource))
tracer_provider = trace.get_tracer_provider()

# Enrich spans with user id for tracing
tracer_provider.add_span_processor(SpanEnrichingProcessor())

# Add console exporter (stdout) for tracing
trace_exporter = AzureMonitorTraceExporter()
tracer_provider.add_span_processor(BatchSpanProcessor(trace_exporter))

# Get a tracer for manual instrumentation if needed
tracer = trace.get_tracer(__name__)

##########
########## Setup Flask session management
##########

# Create an instance of a Flask App and configure it for server-side sessions
# This is required to securely store the user's authentication tokens without hitting browser cookie size limits, 
# especially after consenting to multiple scopes for the agent interactions.
app = Flask(__name__)

# Instrument flask and requests for OpenTelemetry tracing and logging
FlaskInstrumentor.instrument_app(app)
RequestsInstrumentor().instrument()

# Set the key used to sign the cookies sent to the user's browser that contains the session id that associates the user
# to the server-side session data
app.secret_key = os.getenv("FLASK_SECRET_KEY", "somedumbshitforgetaboutit")

# Storing in filesystem because YOLO
app.config["SESSION_TYPE"] = "filesystem"
app.config["SESSION_FILE_DIR"] = ".flask_session"
Session(app)

##########
########## Setup MSAL authentication
##########

# Setup an app-level MSAL instance that is used for application-level tokens
# this is used for every request and is purely for requests that don't have a user
# context
app_msal_client = msal.ConfidentialClientApplication(
    CLIENT_ID,
    authority=AUTHORITY,
    client_credential=CLIENT_SECRET
)

# Setup a request-level MSAL instance that is used for tokens with user-level context
# This is created fresh for every request and either pulls tokens from cache or 
# initates a new authentication and dumps the resulting token into cache
def get_msal_app():
    """Create a ConfidentialClientApplication for MSAL authentication using cached tokens if available"""
    logging.debug("Creating MSAL application instance")

    # Create in memory token cache
    cache = msal.SerializableTokenCache()

    # Check Flask sessions to see if a token cache already exists for the user
    if session.get("token_cache"):
        # If found reload cached tokens into MSAL cache
        cache.deserialize(session["token_cache"])
    else:
        logging.debug("No token cache in session, starting fresh")

    logging.debug(f"MSAL app created for authority: {AUTHORITY}")

    return msal.ConfidentialClientApplication(
        CLIENT_ID,
        authority=AUTHORITY,
        client_credential=CLIENT_SECRET,
        token_cache=cache
    )

def get_delegated_access_token_for_scope(scopes: list[str]):
    """Get a valid delegated access token for specific scopes, returning None if consent is needed.
    Args:
        scopes (list[str]): The scopes for which to acquire an access token.
    Returns:
        str or None: The access token if available, or None if user consent is required.
    """
    # Create a ConfidentialClientApplication for MSAL authentication using cached tokens if available 
    msal_app = get_msal_app()

    # Retrieve the list of accounts from the token cache related to the user's session
    accounts = msal_app.get_accounts()
    
    # If there aren't any accounts in the cache then return None which will trigger a new authentication flow
    if not accounts:
        logging.debug("No accounts found in token cache, user needs to authenticate.")
        return None
    
    # Acquire a token silently for the user. This uses the first entry because every user will have their own session and that cache
    # will only ever return the account related to the user's session (based on session cookie in their browser). Acquire an access token
    # only if the current access token in cache is expired or about to expire (less than 1 hour).
    logging.debug("User account found in token cache for accounts[0], attempting to acquire token silently for scopes: %s", scopes)
    result = msal_app.acquire_token_silent(
        scopes=scopes,
        account=accounts[0]
    )
    
    # Checks to see if access token was returned and whether or not its a new token and doesn't exist in cache
    # If the token is new, store in it the session cache for Flask and if not just return it to save I/O
    if result and "access_token" in result:
        if msal_app.token_cache.has_state_changed:
            logging.debug("Token cache has changed, serializing and storing in session.")
            session["token_cache"] = msal_app.token_cache.serialize()
        logging.debug("Access token acquired successfully for scopes: %s", scopes)
        return result["access_token"]
    
    error_desc = result.get("error_description") if result else "No result returned"
    logging.error("Failed to acquire delegated token silently: %s", error_desc)
    return None

def get_access_token_for_app(scopes: list[str]):
    """Get an access token for the application using a shared MSAL instance via client credentials flow."""
    result = app_msal_client.acquire_token_for_client(scopes=scopes)
    if result and "access_token" in result:
        logging.debug("Access token acquired successfully for app with scopes: %s", scopes)
        return result["access_token"]
    error_desc = result.get("error_description") if result else "No result returned"
    logging.error("Failed to acquire app token: %s", error_desc)
    return None

##########
########## Helper functions
##########

def get_user_profile(token: str) -> dict | None:
    """Call Microsoft Graph API to get the user's profile
    Args:
        token (str): The access token for Microsoft Graph API
    Returns:
        dict: The user's profile information returned from Microsoft Graph API, or None if the API call fails
    """
    # Grab the displayName, mail, city, jobTitle, and officeLocation attributes from the MS Graph
    graph_url = "https://graph.microsoft.com/v1.0/me?$select=displayName,mail,city,jobTitle,officeLocation"
    
    # Try the call and return an exception if it fails due to connection issue, DNS, TLS, timeout
    try:
        response = requests.get(
            graph_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=10
        )
    except requests.exceptions.RequestException as e:
        logging.error("Graph API request failed while fetching user profile: %s", e)
        return None
    
    # Got a response but make sure it's the status code we expect
    if response.status_code != 200:
        logging.error("Graph API error: %s - %s", response.status_code, response.text)
        return None
    profile = response.json()
    logging.debug("User profile retrieved successfully: %s", profile)
    return profile

def decode_jwt_part(token, part='payload') -> dict:
    """Decode a JWT header or payload without verifying the signature as a way to inspect the token's contents.
    Args:
        token (str): The raw JWT string
        part (str): 'header' or 'payload'
    Returns:
        dict or None: The decoded JSON, or None if decoding fails
    """
    try:
        index = 0 if part == 'header' else 1
        segment = token.split('.')[index]
        # Re-pad base64url to standard base64
        padding = 4 - len(segment) % 4
        segment += '=' * (padding % 4)
        decoded = base64.urlsafe_b64decode(segment)
        logging.debug("Decoded JWT %s: %s", part, decoded)
        return json.loads(decoded)
    except Exception as e:
        logging.error("Failed to decode JWT %s: %s", part, e)
        return None

def is_safe_return_to(path: str) -> bool:
    """Check whether a return_to value is safe to redirect to.
    Only allows exact matches against a fixed allow-list of internal routes, preventing
    user-supplied return_to values from redirecting users to an attacker-controlled site.
    Args:
        path (str): The return_to value supplied by the caller (e.g. from a query parameter)
    Returns:
        bool: True if path is a known-safe internal route, False otherwise
    """
    return path in ALLOWED_RETURN_TO_PATHS

def get_groups_assigned_to_app(token: str) -> list | None:
    """Call the Microsoft Graph API to get the groups assigned to the application's service principal
    Args:
        token (str): The app-level access token for Microsoft Graph API
    Returns:
        list or None: A list of group objects assigned to the application's service principal, or None if the API call fails
    """
    # Dynamically retrieve the service principal ID using the client ID
    # Try the call and return an exception if it fails due to connection issue, DNS, TLS, timeout
    try:
        sp_response = requests.get(
            f"https://graph.microsoft.com/v1.0/servicePrincipals?$filter=appId eq '{CLIENT_ID}'&$select=id",
            headers={"Authorization": f"Bearer {token}"},
            timeout=10
        )
    except requests.exceptions.RequestException as e:
        logging.error("Graph API request failed while retrieving service principal: %s", e)
        return None

    # Got a response but make sure it's the status code we expect
    if sp_response.status_code != 200:
        logging.error("Failed to retrieve service principal: %s - %s", sp_response.status_code, sp_response.text)
        return None
    
    sp_results = sp_response.json().get("value", [])
    if not sp_results:
        logging.error("No service principal found for appId: %s", CLIENT_ID)
        return None
    
    sp_id = sp_results[0].get("id")

    # Get the groups assigned to the service principal
    # Try the call and return an exception if it fails due to connection issue, DNS, TLS, timeout
    try:
        response = requests.get(
            f"https://graph.microsoft.com/v1.0/servicePrincipals/{sp_id}/appRoleAssignedTo?$select=principalId,principalDisplayName,principalType",
            headers={"Authorization": f"Bearer {token}"},
            timeout=10
        )
    except requests.exceptions.RequestException as e:
        logging.error("Graph API request failed while fetching app-assigned groups: %s", e)
        return None
    
    # Got a response but make sure it's the status code we expect
    if response.status_code != 200:
        logging.error(f"Graph API error when fetching app groups: {response.status_code} - {response.text}")
        return None
    
    assignments = response.json().get("value", [])
    return [a for a in assignments if a.get("principalType") == "Group"]

def is_transitive_member(user_id: str, group_id: str, token: str) -> bool | None:
    """Call the Microsoft Graph API to check if a user is a transitive member of a group.
    Args:
        user_id (str): The object ID of the user
        group_id (str): The object ID of the group
        token (str): The app-level access token for Microsoft Graph API
    Returns:
        bool or None: True if the user is a transitive member of the group, False if not, None if the API call fails
    """
    url = f"https://graph.microsoft.com/v1.0/groups/{group_id}/transitiveMembers"
    
    # Try the call and return an exception if it fails due to connection issue, DNS, TLS, timeout
    try:
        response = requests.get(
            url= url,
            headers= {"Authorization": f"Bearer {token}"},
            timeout=10
        )
    except requests.exceptions.RequestException as e:
        logging.error(f"Graph API request failed while checking transitive membership: {e}")
        return None

    # Got a response but make sure it's the status code we expect
    if response.status_code != 200:
        logging.error(f"Graph API error when checking transitive membership: {response.status_code} - {response.text}")
        return None
    
    for member in response.json().get("value", []):
        if member.get("id") == user_id:
            logging.debug(f"User {user_id} is a transitive member of group {group_id}.")
            return True
    return False

##########
########## Flask routes
##########

## Endpoint for index page
@app.route("/")
def index():
    if "user" in session:
        return render_template("home.html", username=session["user"]["name"])
    return render_template("login.html")

## Endpoint for login which redirects to Microsoft Entra ID for authentication
## Also handles incremental consent by accepting scopes and return_to query parameters
@app.route("/login")
def login():
    # Get optional scopes and return_to from query params
    # Scopes can be comma-separated for multiple scopes, or a single scope
    scopes_param = request.args.get("scopes", "")
    scopes = scopes_param.split(",") if scopes_param else SCOPES
    return_to = request.args.get("return_to", "/")

    # Reject any return_to that isn't a known-safe internal route to prevent an open-redirect
    # vulnerability (e.g. /login?return_to=https://evil.com). Silently fall back to "/" rather
    # than erroring, since a bad return_to shouldn't block the user from logging in.
    if not is_safe_return_to(return_to):
        return_to = "/"

    # Save where to redirect after authentication/consent
    if return_to != "/":
        session["login_return_to"] = return_to
    
    # Create the MSAL app using the client id and client secret
    msal_app = get_msal_app()
    
    # Get accounts to support incremental consent with login_hint
    accounts = msal_app.get_accounts()
    
    # Create the auth code flow with pkce
    flow = msal_app.initiate_auth_code_flow(
        scopes=scopes,
        redirect_uri=REDIRECT_URI,
        login_hint=accounts[0].get("username") if accounts else None,
        response_mode="form_post"
    )
    # Store the flow in the session store, keyed by its own unique state value, because
    # this includes the code_verifier for PKCE. Keying by state (rather than a single shared
    # key) prevents concurrent /login attempts (e.g. multiple tabs) from overwriting each
    # other's flow before either completes.
    auth_flows = session.setdefault("auth_flows", {})
    auth_flows[flow["state"]] = flow

    # Evict the oldest flow(s) if we've exceeded the cap, so an ever-growing number of
    # abandoned logins can't accumulate in the session indefinitely. Dicts preserve
    # insertion order (Python 3.7+), so the first key is always the oldest.
    while len(auth_flows) > MAX_AUTH_FLOWS:
        auth_flows.pop(next(iter(auth_flows)))
    session["auth_flows"] = auth_flows

    return redirect(flow["auth_uri"])

## Endpoint for handling the callback (redirect URI) from Microsoft Entra ID after authentication
@app.route("/callback", methods=["GET", "POST"])
def callback():

    # Grab the state value Entra ID sent back so we can look up the matching flow.
    # form_post response_mode delivers the auth response (including state) via POST body.
    state = request.form.get("state")

    # Grab this specific flow from the session store to get the code_verifier for PKCE.
    # Flows are keyed by state so concurrent /login attempts (e.g. multiple tabs) each
    # get their own entry instead of overwriting a single shared one.
    auth_flows = session.get("auth_flows", {})
    flow = auth_flows.get(state) if state else None

    if not flow:
        return "Login failed. Server error.", 400
    
    msal_app = get_msal_app()

    # Complete the flow with PKCE
    # form_post response_mode delivers the auth response via POST body
    result = msal_app.acquire_token_by_auth_code_flow(
        auth_code_flow = flow, 
        auth_response = request.form
    )

    # Remove this flow now that it's been used, regardless of outcome, so it doesn't
    # linger in the session or get reused. Other in-flight tabs' flows are unaffected.
    auth_flows.pop(state, None)
    session["auth_flows"] = auth_flows

    # If the login fails return an error message
    if "error" in result:
        return f"Login failed: {result.get('error_description')}", 400

    # Guard against a result that succeeded but didn't include id token claims — without this
    # check session["user"] could become None while "user" in session stays True, silently
    # bypassing every "if 'user' not in session" guard elsewhere in the app.
    if not result.get("id_token_claims"):
        return "Login failed: no user claims returned", 400
    
    # Store the user's id token claims in session and the token cache for future use
    session["user"] = result.get("id_token_claims")
    session["token_cache"] = msal_app.token_cache.serialize()
    
    # Check for return_to from either consent or login flow
    return_to = session.pop("login_return_to", None) or session.pop("consent_return_to", None)
    return redirect(return_to if return_to else url_for("index"))

## Endpoint for displaying the user's profile information fetched from Microsoft Graph API using the access token 
## obtained using authorization code flow
@app.route("/profile")
def profile():

    ## Check to see if user is authenticated and if not redirect to login page
    if "user" not in session:
        return redirect(url_for("login"))
    
    # Get a valid access token for Microsoft Graph API using User.Read scope
    profile_data = get_user_profile(get_delegated_access_token_for_scope(['User.Read']))
    if not profile_data:
        return "Failed to fetch profile data", 500
    
    return render_template(
        "profile.html",
        username=session["user"]["name"],
        profile=profile_data
    )

## Endpoint for displaying contents of id token, access token, and refresh token
@app.route("/tokens")
def tokens():
    # Check to see if user is authenticated and if not redirect to login page
    if "user" not in session:
        return redirect(url_for("login"))

    # Retrieve the token cache from the session and deserialize it to access the raw tokens
    cache = msal.SerializableTokenCache()
    if session.get("token_cache"):
        cache.deserialize(session["token_cache"])

    raw_cache = cache.serialize()
    cache_data = json.loads(raw_cache)

    access_token_raw = None
    id_token_raw = None

    # Loop through the cached access tokens to find the one for user.read
    for entry in cache_data.get("AccessToken", {}).values():
        if "user.read" in entry.get("target", "").lower():
            access_token_raw = entry.get("secret")
            break

    for entry in cache_data.get("IdToken", {}).values():
        # Skip the cache key because who cares
        id_token_raw = entry.get("secret")
        break

    # Decode JWTs server-side — raw tokens are never sent to the browser
    access_token = {
        "header":  decode_jwt_part(access_token_raw, 'header')  if access_token_raw else None,
        "payload": decode_jwt_part(access_token_raw, 'payload') if access_token_raw else None,
    } if access_token_raw else None

    id_token = {
        "header":  decode_jwt_part(id_token_raw, 'header')  if id_token_raw else None,
        "payload": decode_jwt_part(id_token_raw, 'payload') if id_token_raw else None,
    } if id_token_raw else None

    return render_template(
        "tokens.html",
        username=session["user"]["name"],
        access_token=access_token,
        id_token=id_token
    )

## Endpoint for showing group membership both direct and nested fetched from Microsoft Graph API
## Uses application-level token to fetch the groups assigned to the application's service princpial
@app.route("/groups")
def groups():
    """Call the Microsoft Graph API to display the friendly group names and fetch transitive group membership"""
    if "user" not in session:
        return redirect(url_for("login"))
    
    # Get the groups claim from the id token — these are the direct group memberships
    token_groups = session["user"].get("groups", [])

    # Get an app-level token to query the service principal's assigned groups
    app_token = get_access_token_for_app(
        [
            "https://graph.microsoft.com/.default"
        ]
    )
    if not app_token:
        return "Failed to acquire app token", 500

    # Get the groups assigned to the application
    app_assigned_groups = get_groups_assigned_to_app(app_token)

    # Cover case where API call failed
    if app_assigned_groups is None:
        return "Failed to fetch groups assigned to the application", 500
    
    ## For each group assigned to the app, check if the user is a transitive member

    # Grab the user's object ID from the token claims to check group membership
    user_id = session["user"].get("oid")
    
    # Build a list of group memberships with display names and membership status
    group_memberships = []
    for group in app_assigned_groups:
        group_id = group.get("principalId")
        display_name = group.get("principalDisplayName")
        in_token = group_id in token_groups
        # is_transitive_member returns None if the Graph API call failed, which is distinct
        # from a confirmed False (not a member) — treat it separately so a failed check isn't
        # silently reported as "not a member".
        transitive_result = is_transitive_member(user_id, group_id, app_token)
        is_member = in_token or bool(transitive_result)
        group_memberships.append({
            "id": group_id,
            "displayName": display_name,
            # inToken means the user is a direct member of the group
            "inToken": in_token,
            # isMember means the user is a transitive member of the group
            "isMember": is_member,
            # True if the transitive-membership check failed (Graph API error) and we
            # couldn't otherwise confirm membership via the token's groups claim
            "membershipCheckFailed": transitive_result is None and not in_token
        })

    return render_template(
        "groups.html",
        username=session["user"]["name"],
        groups=group_memberships
    )

## Endpoint for showing a user story fetched by the backend API which fetches it from Azure Storage
## Uses a delegated user-level access token
@app.route("/story")
def story():
    """Call the backend API to fetch the user story and display it"""
    if "user" not in session:
        return redirect(url_for("login"))

    backend_token = get_delegated_access_token_for_scope([f"api://{BACKEND_APP_ID}/user_story.read"])
    
    if not backend_token:
        # User needs to consent to backend scope - redirect to login with the scope
        return redirect(url_for("login", scopes=f"api://{BACKEND_APP_ID}/user_story.read", return_to="/story"))

    # Try the call and return an exception if it fails due to connection issue, DNS, TLS, timeout
    try:
        response = requests.get(
            f"{BACKEND_URL}/story",
            headers={"Authorization": f"Bearer {backend_token}"},
            timeout=(10, 60)
        )
    except requests.exceptions.RequestException as e:
        logging.error("Backend request failed while fetching story: %s", e)
        return "Failed to fetch story: backend request failed", 502

    # Got a response but make sure it's the status code we expect
    if response.status_code != 200:
        return f"Failed to fetch story: {response.status_code} - {response.text}", 500

    data = response.json()

    return render_template(
        "story.html",
        username=session["user"]["name"],
        story=data.get("story"),
        obo_token=data.get("obo_token")  # pass token info to template
    )

## Endpoint for showing an interface where the user can type a scope and get back the raw access token even when consent is required
##
@app.route("/token-debug")
def token_debug():
    """Render a debug interface for testing access token retrieval for arbitrary scopes."""
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("token_debug.html", username=session["user"]["name"])

## Endpoint for obtaining and returning access tokens for a user provided scope
##
@app.route("/token", methods=["POST"])
def token():
    """Return an access token for a user-provided scope, or an error if consent is needed."""
    if "user" not in session:
        return {"error": "auth", "redirect": url_for("login")}, 401

    # Get the requested scope from the POST body
    payload = request.get_json() or {}
    requested_scope = payload.get("scope")
    if not requested_scope:
        return {"error": "invalid_request", "detail": "Missing 'scope' in request body"}, 400

    # Get a valid delegated access token for the requested scope
    token = get_delegated_access_token_for_scope([requested_scope])
    if not token:
        # No token means the user still needs to consent to the requested scope. Redirect back
        # to /token-debug (the page that calls this endpoint) rather than /token itself, since
        # /token is a POST-only API route and can't be redirected to via GET after login.
        return {"error": "consent", "redirect": url_for("login", scopes=requested_scope, return_to="/token-debug")}, 401

    return {"access_token": token}

## Endpoint for showing the chat user interface
## 
@app.route("/chat")
def chat():
    """Render a chat interface"""
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("chat.html", username=session["user"]["name"])

## Endpoint that sends the user's prompt to the backend API and returns the response from the LLM
## Uses a delegated user-level access token to call the backend API which is passed downstream to Foundry
@app.route("/chat/send", methods=["POST"])
def chat_send():
    """Forward a chat request to the backend using the user's backend-scoped token.

    The browser never sees the token. Supports both streaming (Server-Sent Events)
    and non-streaming (JSON) responses depending on the "stream" flag in the request.
    """
    # Check to see if user is authenticated and if not tell the browser to redirect to login
    if "user" not in session:
        return {"error": "auth", "redirect": url_for("login")}, 401

    # Get a valid delegated access token scoped to the backend API
    backend_token = get_delegated_access_token_for_scope([f"api://{BACKEND_APP_ID}/chat.write"])
    if not backend_token:
        # No token means the user still needs to consent to the backend scope
        return {"error": "consent", "redirect": url_for("login", scopes=f"api://{BACKEND_APP_ID}/chat.write", return_to="/chat")}, 401

    # Build the request body forwarded to the backend
    payload = request.get_json() or {}
    stream = bool(payload.get("stream", False))
    body = {
        "messages": payload.get("messages", []),
        "auth_mode": payload.get("auth_mode", "obo"),
        "stream": stream,
        "user_security_context": bool(payload.get("user_security_context", False))
    }

    # Streaming path — pass the backend's Server-Sent Events straight through to the browser
    if stream:
        # Try the call and return an exception if it fails due to connection issue, DNS, TLS, timeout
        try:
            upstream = requests.post(
                f"{BACKEND_URL}/chat",
                headers={"Authorization": f"Bearer {backend_token}"},
                json=body,
                stream=True,
                timeout=(10, 60)
            )
        except requests.exceptions.RequestException as e:
            logging.error("Backend request failed while starting chat stream: %s", e)
            return {"error": "backend", "detail": "Backend request failed"}, 502

        # Got a response but make sure it's the status code we expect
        if upstream.status_code != 200:
            return {"error": "backend", "detail": upstream.text}, upstream.status_code

        def generate():
            try:
                for chunk in upstream.iter_content(chunk_size=None):
                    if chunk:
                        yield chunk
            except requests.exceptions.RequestException as e:
                logging.error("Backend stream failed mid-response: %s", e)

        return Response(stream_with_context(generate()), mimetype="text/event-stream")

    # Non-streaming path — return the backend's JSON response
    # Try the call and return an exception if it fails due to connection issue, DNS, TLS, timeout
    try:
        resp = requests.post(
            f"{BACKEND_URL}/chat",
            headers={"Authorization": f"Bearer {backend_token}"},
            json=body,
            timeout=(10, 60)
        )
    except requests.exceptions.RequestException as e:
        logging.error("Backend request failed while sending chat message: %s", e)
        return {"error": "backend", "detail": "Backend request failed"}, 502
    # Got a response but make sure it's the status code we expect
    if resp.status_code != 200:
        return {"error": "backend", "detail": resp.text}, resp.status_code
    return resp.json()

## Endpoint for logging out the user by clearing the session and redirecting to the index page
##
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

if __name__ == "__main__":
    print("Starting Flask app...")
    print(f"Open {FRONTEND_URI} in your browser")
    app.run(port=FRONTEND_PORT, use_reloader=False)