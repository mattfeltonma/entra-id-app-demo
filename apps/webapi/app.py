##########
########## Load libraries
##########

# Normal shit
import os
import time
import json
import logging
from dotenv import load_dotenv

# FastAPI stuff
import jwt
from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

# Azure Storage stuff
from azure.storage.blob import BlobServiceClient
from azure.core.credentials import AccessToken

# Azure Foundry stuff
from openai import OpenAI

# MS authentication library
import msal

# Tracing imports
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.resources import Resource
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.requests import RequestsInstrumentor
from azure.monitor.opentelemetry.exporter import AzureMonitorTraceExporter

# Logging imports
from opentelemetry._logs import set_logger_provider
from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
from azure.monitor.opentelemetry.exporter import AzureMonitorLogExporter

##########
########## Setup environment variables
##########

# Load environment variables from .env file
load_dotenv( ".env", override=True)

# Load proxy environment variables from .proxy file if USE_PROXY is set to true
if os.getenv("USE_PROXY", "false").lower() == "true":
    load_dotenv(".proxy")

# Entra ID configuration from environment variables
CLIENT_ID = os.getenv("AZURE_CLIENT_ID")
CLIENT_SECRET = os.getenv("AZURE_CLIENT_SECRET")
TENANT_ID = os.getenv("AZURE_TENANT_ID")
AUTHORITY = f"https://login.microsoftonline.com/{TENANT_ID}"

# Azure Storage configuration from environment variables
STORAGE_ACCOUNT_URL = os.getenv("STORAGE_ACCOUNT_URL")

# Azure Foundry (Azure OpenAI) configuration from environment variables
FOUNDRY_ENDPOINT = os.getenv("FOUNDRY_ENDPOINT")
FOUNDRY_DEPLOYMENT = os.getenv("FOUNDRY_DEPLOYMENT")

# Fail fast at startup if any required configuration is missing, instead of
# failing later with a confusing error from deep inside the Azure SDK/MSAL
required_env_vars = {
    "AZURE_CLIENT_ID": CLIENT_ID,
    "AZURE_CLIENT_SECRET": CLIENT_SECRET,
    "AZURE_TENANT_ID": TENANT_ID,
    "STORAGE_ACCOUNT_URL": STORAGE_ACCOUNT_URL,
    "FOUNDRY_ENDPOINT": FOUNDRY_ENDPOINT,
    "FOUNDRY_DEPLOYMENT": FOUNDRY_DEPLOYMENT,
}
missing_env_vars = [name for name, value in required_env_vars.items() if not value]
if missing_env_vars:
    raise RuntimeError(f"Missing required environment variables: {', '.join(missing_env_vars)}")

# The scopes Foundry (Cognitive Services) accepts. OBO uses the delegated
# user_impersonation scope, app-only uses the .default scope.
FOUNDRY_SCOPE_OBO = ["https://cognitiveservices.azure.com/user_impersonation"]
FOUNDRY_SCOPE_APP = ["https://cognitiveservices.azure.com/.default"]

##########
########## Setup OpenTelemetry logging
##########

# Configure the name of the service that will be displayed in Application Insights
resource = Resource.create({"service.name": "entra-demo-backend"})

# Configure a logging provider
logger_provider = LoggerProvider(resource=resource)
set_logger_provider(logger_provider)

# Setup a log exporter to Application Insights
log_exporter = AzureMonitorLogExporter()
logger_provider.add_log_record_processor(BatchLogRecordProcessor(log_exporter))

# Create a handler for logging
handler = LoggingHandler(level=logging.NOTSET, logger_provider=logger_provider)
logging.getLogger().addHandler(handler)
logging.getLogger().setLevel(logging.INFO)

# Reduce garbage by by setting these App Insights loggers to WARNING
logging.getLogger("azure.core.pipeline.policies.http_logging_policy").setLevel(logging.WARNING)
logging.getLogger("azure.monitor.opentelemetry.exporter.export").setLevel(logging.WARNING)

# Create a module level logger
logger = logging.getLogger(__name__)

##########
########## Setup OpenTelemetry tracing
##########

# Configure a tracing provider
trace.set_tracer_provider(TracerProvider(resource=resource))
tracer_provider = trace.get_tracer_provider()

# Add exporter for App Insights
trace_exporter = AzureMonitorTraceExporter()
tracer_provider.add_span_processor(BatchSpanProcessor(trace_exporter))

# Get a tracer for custom spans if the need pops up
tracer = trace.get_tracer(__name__)

# Instrument requests library for HTTP tracing and logging
RequestsInstrumentor().instrument()

##########
########## Setup FastAPI app
##########

# Create a FastAPI instance for the backend API
app = FastAPI(
    title="Entra ID Demo Backend", 
    description="A demo backend API that uses Entra ID to run tasks on a user's behalf"
)

# Instrument FastAPI for OpenTelemetry tracing and logging
FastAPIInstrumentor.instrument_app(app)

##########
########## Setup MSAL authentication
##########

########## Models
##########

# Custom class that converts the raw token from MSAL into an object the Azure SDK can use
class TokenCredential:
    """Wraps a raw token string in a credential object the Azure SDK expects."""
    def __init__(self, token: str):
        self.token = token

    def get_token(self, *scopes, **kwargs):
        # The expiry is set to 1 hour from now - MSAL will handle refreshing via the cache
        return AccessToken(self.token, int(time.time()) + 3600)

# Create a Pydantic model for the UserSecurityContext which is required by Purview/Defender
# to log user information downstream when not passing the user's identity directly in the access token
class UserSecurityContext(BaseModel):
    """The user's security context used by Foundry for Defender/Purview integrations."""
    application_name: str | None = None
    end_user_id: str | None = None
    end_user_tenant_id: str | None = None
    source_ip: str | None = None

    def to_dict(self) -> dict:
        # Only include fields that were actually set (drop None values)
        return self.model_dump(exclude_none=True)
    
########## Setup MSAL client and verify the incoming access token
##########

# Setup an app-level MSAL instance that is used for application-level tokens
app_msal_client = msal.ConfidentialClientApplication(
    CLIENT_ID,
    authority=AUTHORITY,
    client_credential=CLIENT_SECRET
)

# Extract the bearer token string from the Authorization header
security = HTTPBearer()

# Verify the incoming token, extract the payload, and check to ensure the right scope is there
# Use FastAPIs dependency injection system to run this function before the endpoint handlers
# which will call the security dependency to extract the token from the Authorization header
# and then take the return and add it to the parameter for this function
def require_scope(required_scope: str):
    """Returns a FastAPI dependency that validates the token and required scope."""
    def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
        token = credentials.credentials
        logger.debug("Verifying incoming access token")
        try:
            jwks_uri = f"https://login.microsoftonline.com/{TENANT_ID}/discovery/v2.0/keys"
            jwks_client = jwt.PyJWKClient(jwks_uri)
            signing_key = jwks_client.get_signing_key_from_jwt(token)
            payload = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=CLIENT_ID
            )
            logger.debug(f"Token validated successfully for user: {payload.get('oid')}")

            # Split the space-separated scp claim into a list; treat a missing/empty
            # claim as no granted scopes (not a list containing one empty string)
            granted_scopes = payload.get("scp").split(" ") if payload.get("scp") else []
            print(f"Token scopes: {granted_scopes}")
            if required_scope not in granted_scopes:
                logger.error(f"Token validation failed: required scope '{required_scope}' not found in token scopes: {granted_scopes}")
                raise HTTPException(status_code=403, detail=f"Required scope '{required_scope}' not found in token")

            trace.get_current_span().set_attribute("enduser.id", payload.get("oid", ""))
            return payload
        except HTTPException:
            # Let our own 403 (missing scope) propagate as-is
            raise
        except jwt.ExpiredSignatureError:
            logger.error("Token validation failed: token has expired")
            raise HTTPException(status_code=401, detail="Token has expired")
        except jwt.InvalidTokenError as e:
            logger.error(f"Token validation failed: invalid token: {e}")
            raise HTTPException(status_code=401, detail=f"Invalid token: {e}")
        except Exception as e:
            logger.error(f"Token validation failed: {e}")
            raise HTTPException(status_code=401, detail=f"Token validation failed: {e}")

    return verify_token
###########
########### Obtain an access token for a specific downstream resource using the OBO flow with MSAL
###########

# Use MSAL to obtain an access token for a downstream resource using
# OBO flow
def get_obo_token(user_token: str, scopes: list[str]) -> str:
    """Exchange the incoming user token for a new token using the OBO flow.
    Args:
        user_token (str): The bearer token passed in by the frontend.
        scopes (list[str]): The downstream scopes to request (e.g. MS Graph).
    Returns:
        str: The access token for the downstream resource.
    Raises:
        HTTPException: If a token could not be acquired.
    """

    # Decode the incoming token to get the oid/tid which will be used to search the
    # MSAL in-memory cache
    unverified_claims = jwt.decode(user_token, options={"verify_signature": False})
    oid = unverified_claims.get("oid")
    tid = unverified_claims.get("tid")

    # Iterate through the cache to see if there is already a token for the user and with the requested scopes
    if oid and tid:
        home_account_id = f"{oid}.{tid}"

        # Look through the cached accounts for one that matches this user
        account = None
        for cached_account in app_msal_client.get_accounts():
            if cached_account.get("home_account_id") == home_account_id:
                account = cached_account
                break
        # If an account found, have MSAL silently grab a token from cache
        if account:
            logger.debug(f"Trying silent token acquisition for scopes: {scopes}")
            result = app_msal_client.acquire_token_silent(scopes, account=account)
            if result and "access_token" in result:
                logger.debug(f"OBO token served from cache for scopes: {scopes}")
                return result["access_token"]

    # No cached token found so kick off OBO
    logger.debug(f"Attempting OBO token acquisition for scopes: {scopes}")
    
    result = app_msal_client.acquire_token_on_behalf_of(
        user_assertion=user_token,
        scopes=scopes
    )

    if result and "access_token" in result:
        logger.debug(f"OBO token acquired successfully for scopes: {scopes}")
        return result["access_token"]
    
    error = result.get('error') if result else 'No result'
    error_desc = result.get('error_description') if result else 'No result returned'
    logger.error(f"OBO token acquisition failed: {error} - {error_desc}")
    raise HTTPException(status_code=401, detail=f"Failed to acquire OBO token: {error_desc}")

##########
########## Functions specific to the /story endpoint
##########

# Get the user's object ID from the access token
def get_user_object_id(payload: dict) -> str | None:
    """Extract the user's object ID from the token payload.
    Args:
        payload (dict): The decoded token payload.
    Returns:
        str or None: The user's object ID, or None if not present (e.g. app-only tokens).
    """
    # The oid claim is used to identify the user's object ID in the directory, and is included in tokens issued for users
    # It is not included in tokens issued for applications, so this function will return None if the token is an app-only token
    oid = payload.get("oid", None)
    if oid:
        logger.debug(f"Extracted user object ID: {oid}")
    else:
        logger.warning("No object ID found in token payload")
    return oid

# Get the user's story from Azure Storage based on their object ID
def get_user_story(user_token: str, object_id: str) -> str:
    """Fetch the user's story from Azure Storage based on their object ID.
    Args:
        user_token (str): The raw bearer token from the incoming request.
        object_id (str): The user's object ID, used as the blob name to fetch their story.
    Returns:
        str: The user's story.
    """
    logger.debug(f"Fetching user story from Azure Storage for container: {object_id}")
    # Exchange the user's token for one scoped to Azure Storage using OBO
    # (get_obo_token raises an HTTPException itself if this fails)
    obo_token = get_obo_token(user_token, ["https://storage.azure.com/user_impersonation"])

    blob_service_client = BlobServiceClient(
        account_url=STORAGE_ACCOUNT_URL,
        credential=TokenCredential(obo_token)
    )

    try:
        blob_client = blob_service_client.get_blob_client(
            container=object_id,
            blob="user_story.txt"
        )
        logger.debug(f"Downloading blob from container {object_id}: user_story.txt")
        story = blob_client.download_blob().readall().decode("utf-8")
        logger.debug(f"Successfully retrieved user story ({len(story)} bytes)")
        return story
    except Exception as e:
        logger.error(f"Failed to fetch story from Azure Storage: {e}")
        raise HTTPException(status_code=404, detail=f"Story not found for user: {e}")

##########
########## Functions specific to the /chat endpoint
##########

########## Models
##########

# The shape of an individual chat message in the conversation history
class ChatMessage(BaseModel):
    role: str       # "user" or "assistant"
    content: str

# The request body for the chat endpoint
class ChatRequest(BaseModel):
    messages: list[ChatMessage]     # full conversation history so the model has context
    auth_mode: str = "obo"          # "obo" (user identity) or "app" (application identity)
    stream: bool = False            # whether to stream the reply token by token
    user_security_context: bool = False  # only meaningful in app mode; set from the UI checkbox

########### Functions to handle setting up the Foundry client
###########

# Get a token for Foundry using either the OBO flow (user identity) or the
# client credentials flow (application identity)
def get_foundry_token(auth_mode: str, user_token: str) -> str:
    """Acquire a Foundry token using the chosen auth flow.
    Args:
        auth_mode (str): "app" for application identity, otherwise OBO (user identity)
        user_token (str): The raw bearer token from the incoming request (used for OBO).
    Returns:
        str: The access token for Foundry.
    Raises:
        HTTPException: If a token could not be acquired.
    """
    logger.debug(f"Acquiring Foundry token using auth_mode: {auth_mode}")
    if auth_mode == "app":
        # Application identity via client credentials - like the /groups feature
        logger.debug("Using client credentials flow for Foundry token")
        result = app_msal_client.acquire_token_for_client(scopes=FOUNDRY_SCOPE_APP)
        if result and "access_token" in result:
            logger.debug("Foundry app token acquired successfully")
            return result["access_token"]
        error = result.get('error') if result else 'No result'
        error_desc = result.get('error_description') if result else 'No result returned'
        logger.error(f"Foundry app token acquisition failed: {error} - {error_desc}")
        raise HTTPException(status_code=401, detail=f"Failed to acquire Foundry app token: {error_desc}")

    # User identity via OBO - like the /story feature
    logger.debug("Using OBO flow for Foundry token")
    return get_obo_token(user_token, FOUNDRY_SCOPE_OBO)

# Build the foundry client
def build_foundry_client(token: str) -> OpenAI:
    """Create an OpenAI client that authenticates with an Entra access token.
    Args:
        token (str): A token scoped to Cognitive Services (from OBO or app auth).
    Returns:
        OpenAI: An instance of the OpenAI client
    """
    logger.debug(f"Building Foundry client for endpoint: {FOUNDRY_ENDPOINT}")
    return OpenAI(
        base_url=f"https://{FOUNDRY_ENDPOINT}",
        api_key=token
    )

###########
########### API endpoints
###########

# Basic health check endpoint to verify the backend is running
@app.get("/health")
async def health():
    """Provides a simple health endpoint"""
    logger.debug("Health check endpoint called")
    return {"status": "healthy"}

# Retrieve the user's story from Azure Storage and return it along with the OBO token claims
@app.get("/story")
async def get_story(
    claims: dict = Depends(require_scope("user_story.read")),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Fetch the user's story from Azure Storage and return it along with the OBO token claims."""
    logger.info("Processing /story request")
    
    object_id = get_user_object_id(claims)
    if not object_id:
        logger.error("No object ID found in token")
        raise HTTPException(status_code=400, detail="No object ID found in token")
    
    # Get the OBO token so we can decode and return its claims
    # (get_obo_token raises an HTTPException itself if this fails)
    obo_token = get_obo_token(credentials.credentials, ["https://storage.azure.com/user_impersonation"])

    # Decode the OBO token claims without verification (already validated by Entra)
    obo_claims = jwt.decode(obo_token, options={"verify_signature": False})

    story = get_user_story(credentials.credentials, object_id)

    logger.info(f"Successfully retrieved story for user {object_id}")
    return {
        "story": story,
        "obo_token": {
            "header": jwt.get_unverified_header(obo_token),
            "payload": obo_claims
        }
    }

# This is the route for chat with a model running in Foundry
@app.post("/chat")
async def chat(
    body: ChatRequest,
    # Verify the incoming access token before running the handler
    claims: dict = Depends(require_scope("chat.write")),
    # once token is verified, grab the raw access token
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Send a chat message to the Foundry model using either OBO or app identity."""
    # Log exactly what the backend received so we can confirm the flags are arriving
    logger.info(f"/chat received - auth_mode={body.auth_mode!r}, user_security_context={body.user_security_context!r}, stream={body.stream!r}")

    # Accquire an access token from Entra ID for Foundry using either OBO or client-credentials
    # (get_foundry_token raises an HTTPException itself if this fails)
    foundry_token = get_foundry_token(body.auth_mode, credentials.credentials)

    # Build the client and the message list to send to the model
    client = build_foundry_client(foundry_token)
    messages = [{"role": m.role, "content": m.content} for m in body.messages]

    # Streaming path - return Server-Sent Events, one chunk per token
    if body.stream:
        def event_stream():
            try:
                
                # Send UserSecurityContext if application has requested it
                extra_body = {}
                if body.user_security_context and body.auth_mode == "app":
                    extra_body["user_security_context"] = UserSecurityContext(
                        application_name="Azure Foundry Demo Chat App",
                        end_user_id=claims.get("oid"),
                        end_user_tenant_id=claims.get("tid"),
                        source_ip=claims.get("ipaddr")
                    ).to_dict()

                    logger.info(f"Sending UserSecurityContext to Foundry: {extra_body['user_security_context']}")

                completion = client.chat.completions.create(
                    model=FOUNDRY_DEPLOYMENT,
                    messages=messages,
                    stream=True,
                    extra_body=extra_body
                )
                for chunk in completion:
                    # Some chunks (e.g. the first role chunk) carry no content
                    if chunk.choices and chunk.choices[0].delta and chunk.choices[0].delta.content:
                        token = chunk.choices[0].delta.content
                        yield f"data: {json.dumps({'delta': token})}\n\n"
                yield f"data: {json.dumps({'done': True})}\n\n"
                
            except Exception as e:
                logger.error(f"Foundry streaming call failed: {e}")
                yield f"data: {json.dumps({'error': str(e)})}\n\n"

        return StreamingResponse(event_stream(), media_type="text/event-stream")

    # Non-streaming
    try:
        # Send UserSecurityContext if application has requested it
        extra_body = {}
        if body.user_security_context and body.auth_mode == "app":
            extra_body["user_security_context"] = UserSecurityContext(
                application_name="Azure Foundry Demo Chat App",
                end_user_id=claims.get("oid"),
                end_user_tenant_id=claims.get("tid"),
                source_ip=claims.get("ipaddr")
            ).to_dict()

            logger.info(f"Sending UserSecurityContext to Foundry: {extra_body['user_security_context']}")

        completion = client.chat.completions.create(
            model=FOUNDRY_DEPLOYMENT,
            messages=messages,
            extra_body=extra_body
        )
        reply = completion.choices[0].message.content
    except Exception as e:
        logger.error(f"Foundry call failed: {e}")
        raise HTTPException(status_code=502, detail=f"Foundry call failed: {e}")

    return {"reply": reply, "auth_mode": body.auth_mode}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8110)