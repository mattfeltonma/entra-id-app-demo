# Normal shit
import os
import requests
import json
import base64
from dotenv import load_dotenv

# MS authentication library
import msal

# Flask stuff
from flask import Flask, redirect, url_for, session, render_template, request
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
CONSENT_REDIRECT_URI=f"{os.getenv('FRONTEND_URI')}/callback"
FRONTEND_URI=os.getenv("FRONTEND_URI")
FRONTEND_PORT=int(os.getenv("FRONTEND_PORT", 8100))
BACKEND_APP_ID=os.getenv("BACKEND_APP_ID", "placeholder")
BACKEND_URL=os.getenv("BACKEND_URL", "placeholder")
BACKEND_SCOPE=os.getenv("BACKEND_SCOPE", "placeholder")

# This is the scope required to retrieve the user profile information from Microsoft Graph. This is displayed in the profile section of the app
SCOPE = ["User.Read"]

##########
########## Setup Flask session management
##########

# Create an instance of a Flask App and configure it for server-side sessions
# This is required to securely store the user's authentication tokens without hitting browser cookie size limits, 
# especially after consenting to multiple scopes for the agent interactions.
app = Flask(__name__)

# Set the key used to sign the cookies sent to the user's browser that contains the session id that associates the user
# to the server-side session data
app.secret_key = os.getenv("FLASK_SECRET_KEY", "supersecretkey")

# Storing in filesystem because YOLO
app.config["SESSION_TYPE"] = "filesystem"
app.config["SESSION_FILE_DIR"] = ".flask_session"
Session(app)

##########
########## Setup MSAL authentication
##########

# Setup an app-level MSAL instance that is used for application-level tokens
app_msal_client = msal.ConfidentialClientApplication(
    CLIENT_ID,
    authority=AUTHORITY,
    client_credential=CLIENT_SECRET
)

def get_msal_app():

    """Create a ConfidentialClientApplication for MSAL authentication using cached tokens if available"""
    # Create in memory token cache
    cache = msal.SerializableTokenCache()
    # Check Flask sessions to see if a token cache already exists for the user
    if session.get("token_cache"):
        # If found reload cached tokens into MSAL cache
        cache.deserialize(session["token_cache"])
    
    return msal.ConfidentialClientApplication(
        CLIENT_ID,
        authority=AUTHORITY,
        client_credential=CLIENT_SECRET,
        token_cache=cache
    )

def get_delegated_token_for_scope(scopes: list[str]):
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
        return None
    
    # Acquire a token silently for the user. This uses the first entry because every user will have their own session and that cache
    # will only ever return the account related to the user's session (based on session cookie in their browser). Acquire an access token
    # only if the current access token in cache is expired or about to expire (less than 1 hour).
    result = msal_app.acquire_token_silent(
        scopes=scopes,
        account=accounts[0]
    )
    
    if result and "access_token" in result:
        if msal_app.token_cache.has_state_changed:
            session["token_cache"] = msal_app.token_cache.serialize()
        return result["access_token"]
    
    return None

def get_access_token_for_app(scopes: list[str]):
    """Get an access token for the application using a shared MSAL instance."""
    result = app_msal_client.acquire_token_for_client(scopes=scopes)
    if "access_token" in result:
        return result["access_token"]
    print(f"Failed to acquire app token: {result.get('error_description')}")
    return None

##########
########## Helper functions
##########

def get_user_profile(token: str) -> str:
    """Call Microsoft Graph API to get the user's profile
    Args:
        token (str): The access token for Microsoft Graph API

    Returns:
        dict: The user's profile information returned from Microsoft Graph API, or None if the API call fails
    """
    # Grab the displayName, mail, city, jobTitle, and officeLocation attributes from the MS Graph
    graph_url = "https://graph.microsoft.com/v1.0/me?$select=displayName,mail,city,jobTitle,officeLocation"
    

    response = requests.get(
        graph_url,
        headers={"Authorization": f"Bearer {token}"}
    )
    
    if response.status_code != 200:
        print(f"Graph API error: {response.status_code} - {response.text}")
        return None
    
    profile = response.json()
    print(profile)
    return profile

def decode_jwt_part(token, part='payload'):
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
        return json.loads(decoded)
    except Exception as e:
        print(f"Failed to decode JWT {part}: {e}")
        return None

def get_groups_assigned_to_app(token: str) -> list:
    """Get the groups assigned to the application's service principal.
    
    Args:
        token (str): The app-level access token for Microsoft Graph API

    Returns:
        list: A list of group objects assigned to the application
    """
    # Dynamically retrieve the service principal ID using the client ID
    sp_response = requests.get(
        f"https://graph.microsoft.com/v1.0/servicePrincipals?$filter=appId eq '{CLIENT_ID}'&$select=id",
        headers={"Authorization": f"Bearer {token}"}
    )

    if sp_response.status_code != 200:
        print(f"Failed to retrieve service principal: {sp_response.status_code} - {sp_response.text}")
        return []
    
    sp_results = sp_response.json().get("value", [])
    if not sp_results:
        print(f"No service principal found for client ID {CLIENT_ID}")
        return []
    
    sp_id = sp_results[0].get("id")

    # Get the groups assigned to the service principal
    response = requests.get(
        f"https://graph.microsoft.com/v1.0/servicePrincipals/{sp_id}/appRoleAssignedTo?$select=principalId,principalDisplayName,principalType",
        headers={"Authorization": f"Bearer {token}"}
    )
    
    if response.status_code != 200:
        print(f"Graph API error when fetching app groups: {response.status_code} - {response.text}")
        return []
    
    assignments = response.json().get("value", [])
    return [a for a in assignments if a.get("principalType") == "Group"]

def is_transitive_member(user_id: str, group_id: str, token: str) -> bool:
    """Check if a user is a transitive member of a group.
    
    Args:
        user_id (str): The object ID of the user
        group_id (str): The object ID of the group
        token (str): The app-level access token for Microsoft Graph API

    Returns:
        bool: True if the user is a transitive member of the group, False otherwise
    """
    url = f"https://graph.microsoft.com/v1.0/groups/{group_id}/transitiveMembers"
    
    response = requests.get(
        url= url,
        headers= {"Authorization": f"Bearer {token}"}
    )

    if response.status_code != 200:
        print(f"Graph API error when checking transitive membership: {response.status_code} - {response.text}")
        return False
    
    for member in response.json().get("value", []):
        if member.get("id") == user_id:
            return True
    return False

def get_groups_display_names(group_ids: list, token: str) -> list:
    """Helper function to get the display names of multiple groups given their IDs by calling Microsoft Graph API.
    
    Args:
        group_ids (list): A list of object IDs of the groups in Entra ID
        token (str): The access token for Microsoft Graph API

    Returns:
        list: A list of display names of the groups, or the original group IDs if the API call fails
    """
    display_names = []
    for group_id in group_ids:
        graph_url = f"https://graph.microsoft.com/v1.0/groups/{group_id}?$select=displayName"
        
        response = requests.get(
            graph_url,
            headers={"Authorization": f"Bearer {token}"}
        )
        
        if response.status_code != 200:
            print(f"Graph API error when fetching group name: {response.status_code} - {response.text}")
            display_names.append(group_id)
            continue
        
        group_info = response.json()
        display_names.append(group_info.get("displayName", group_id))
    
    return display_names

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
@app.route("/login")
def login():
    # Create the MSAL app using the client id and client secret
    msal_app = get_msal_app()
    flow = msal_app.initiate_auth_code_flow(
        scopes=SCOPE,
        redirect_uri=REDIRECT_URI
    )
    # Store the flow in the session store because this include the code_verifier for PKCE
    session["auth_flow"] = flow
    return redirect(flow["auth_uri"])

## Endpoint for handling the callback (redirect URI) from Microsoft Entra ID after authentication
@app.route("/callback")
def callback():
    
    # Grab the flow from the session store to get the code_verifier for PKCE
    flow = session.get("auth_flow", {})

    if not flow:
        return "Login failed. Server error.", 400
    
    msal_app = get_msal_app()

    # Complete the flow with PKCE
    result = msal_app.acquire_token_by_auth_code_flow(
        auth_code_flow = flow, 
        auth_response = request.args
    )

    if "error" in result:
        return f"Login failed: {result.get('error_description')}", 400
    
    session["user"] = result.get("id_token_claims")
    session["token_cache"] = msal_app.token_cache.serialize()
    
    # Remove flow since it's no longer needed and reduces session size
    session.pop("auth_flow", None)
    session.pop("consent_scopes", None)
    
    return_to = session.pop("consent_return_to", None)
    return redirect(return_to if return_to else url_for("index"))

## Endpoint for displaying the user's profile information fetched from Microsoft Graph API using the access token 
## obtained using authorization code flow
@app.route("/profile")
def profile():

    ## Check to see if user is authenticated and if not redirect to login page
    if "user" not in session:
        return redirect(url_for("login"))
    
    # Get a valid access token for Microsoft Graph API using User.Read scope
    profile_data = get_user_profile(get_delegated_token_for_scope(['User.Read']))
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

## Endpoint for showing group membership both direct and nested fetched from Microsoft Graph API using access token
## obtained using client credentials flow
@app.route("/groups")
def groups():
    """Display the friendly group names and fetch transitive group membership"""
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
    
    # For each group assigned to the app, check if the user is a transitive member

    # Grab the user's object ID from the token claims to check group membership
    user_id = session["user"].get("oid")
    
    # Build a list of group memberships with display names and membership status
    group_memberships = []
    for group in app_assigned_groups:
        group_id = group.get("principalId")
        display_name = group.get("principalDisplayName")
        in_token = group_id in token_groups
        is_member = in_token or is_transitive_member(user_id, group_id, app_token)
        group_memberships.append({
            "id": group_id,
            "displayName": display_name,
            "inToken": in_token,        # Direct membership via token claim
            "isMember": is_member       # Includes nested membership
        })

    return render_template(
        "groups.html",
        username=session["user"]["name"],
        groups=group_memberships
    )

@app.route("/story")
def story():
    if "user" not in session:
        return redirect(url_for("login"))

    backend_token = get_delegated_token_for_scope([BACKEND_SCOPE])
    
    if not backend_token:
        scopes = f"{BACKEND_SCOPE}"
        return redirect(url_for("consent", scopes=scopes, return_to="/story"))

    response = requests.get(
        f"{BACKEND_URL}/story",
        headers={"Authorization": f"Bearer {backend_token}"}
    )

    if response.status_code != 200:
        return f"Failed to fetch story: {response.status_code} - {response.text}", 500

    data = response.json()

    return render_template(
        "story.html",
        username=session["user"]["name"],
        story=data.get("story"),
        obo_token=data.get("obo_token")  # pass token info to template
    )

## Endpoint for incremental consent — redirects user to consent to additional scopes
@app.route("/consent")
def consent():
    """Trigger incremental consent for additional scopes."""

    # Check to see if user is authenticated and if not redirect to login page
    if "user" not in session:
        return redirect(url_for("login"))
    
    
    scopes = request.args.get("scopes", "").split(",")
    return_to = request.args.get("return_to", "/")

    # Save where to redirect after consent
    session["consent_return_to"] = return_to


    # Create the MSAL app using the client id and client secret
    msal_app = get_msal_app()
    flow = msal_app.initiate_auth_code_flow(
        scopes=scopes,
        redirect_uri=CONSENT_REDIRECT_URI
    )
    # Store flow in session
    session["auth_flow"] = flow
    return redirect(flow["auth_uri"])

## Endpoint for logging out the user by clearing the session and redirecting to the index page
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

if __name__ == "__main__":
    print("Starting Flask app...")
    print(f"Open {FRONTEND_URI} in your browser")
    app.run(port=FRONTEND_PORT, use_reloader=False)