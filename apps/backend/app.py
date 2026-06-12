# Normal shit
import os
import sys
import time
import logging
from dotenv import load_dotenv

# FastAPI stuff
import jwt
from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

# Azure Storage stuff
from azure.storage.blob import BlobServiceClient
from azure.core.credentials import AccessToken

# MS authentication library
import msal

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

# Azure Storage configuration from environment variables
STORAGE_ACCOUNT_URL = os.getenv("STORAGE_ACCOUNT_URL")

##########
########## Setup logging
##########
def configure_logging(level="DEBUG"):
    """This function configures logging for code being run based on the specified level.
    Args:
        level (str): The logging level to use (e.g., "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL").
    """
    try:
        # Convert the level string to uppercase so it matches what the logging library expects
        logging_level = getattr(logging, level.upper(), None)

        # Setup a logging format
        logging.basicConfig(
            level=logging_level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[logging.StreamHandler(sys.stdout)]
        )
    except Exception as e:
        print(f"Failed to set up logging: {e}", file=sys.stderr)
        sys.exit(1) 

configure_logging("DEBUG")

# Create a module level logger that inherits the config from configure_logging
logger = logging.getLogger(__name__)

##########
########## Setup FastAPI app
##########

# Create a FastAPI instance for the backend API
app = FastAPI(
    title="Entra ID Demo Backend", 
    description="A demo backend API that uses the user's identity context to fetch a user profile."
)

##########
########## Setup MSAL authentication
##########

# Custom class that converts the raw token from MSAL into an object the Azure SDK can use
class OBOTokenCredential:
    """Wraps a raw OBO token string in a credential object the Azure SDK expects."""
    def __init__(self, token: str):
        self.token = token

    def get_token(self, *scopes, **kwargs):
        # The expiry is set to 1 hour from now - MSAL will handle refreshing via the cache
        return AccessToken(self.token, int(time.time()) + 3600)

# Setup an app-level MSAL instance that is used for application-level tokens
app_msal_client = msal.ConfidentialClientApplication(
    CLIENT_ID,
    authority=AUTHORITY,
    client_credential=CLIENT_SECRET
)

# Extract the bearer token from the authorization header of incoming requests
security = HTTPBearer()

# Verify the incoming token and extract the payload
# Use FastAPIs dependency injection system to run this function before the endpoint handlers
def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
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
        return payload
    except jwt.ExpiredSignatureError:
        logger.error("Token validation failed: token has expired")
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError as e:
        logger.error(f"Token validation failed: invalid token: {e}")
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")
    except Exception as e:
        logger.error(f"Token validation failed: {e}")
        raise HTTPException(status_code=401, detail=f"Token validation failed: {e}")

# Use MSAL to obtain an access token for a downstream resource using
# OBO flow
def get_obo_token(user_token: str, scopes: list[str]) -> str:
    """Exchange the incoming user token for a new token using the OBO flow.
    Args:
        user_token (str): The bearer token passed in by the frontend.
        scopes (list[str]): The downstream scopes to request (e.g. MS Graph).
    Returns:
        str: The access token for the downstream resource.
    """

    result = app_msal_client.acquire_token_on_behalf_of(
        user_assertion=user_token,
        scopes=scopes
    )

    if result and "access_token" in result:
        logger.info(f"OBO token acquired successfully for scopes: {scopes}")
        return result["access_token"]
    
    logger.error(f"OBO token acquisition failed: {result.get('error')} - {result.get('error_description')}")
    return None

##########
########## Helper functions
##########

# Get the user's object ID from the access token
def get_user_object_id(payload: dict) -> str:
    """Extract the user's object ID from the token payload.
    Args:
        payload (dict): The decoded token payload.
    Returns:
        str: The user's object ID.
    """
    # The oid claim is used to identify the user's object ID in the directory, and is included in tokens issued for users
    # It is not included in tokens issued for applications, so this function will return None if the token is an app-only token
    return payload.get("oid", None)

def get_user_story(user_token: str, object_id: str) -> str:
    """Fetch the user's story from Azure Storage based on their object ID.
    Args:
        user_token (str): The raw bearer token from the incoming request.
        object_id (str): The user's object ID, used as the blob name to fetch their story.
    Returns:
        str: The user's story.
    """
    # Exchange the user's token for one scoped to Azure Storage using OBO
    obo_token = get_obo_token(user_token, ["https://storage.azure.com/user_impersonation"])

    if not obo_token:
        raise HTTPException(status_code=401, detail="Failed to acquire OBO token for Azure Storage")

    blob_service_client = BlobServiceClient(
        account_url=STORAGE_ACCOUNT_URL,
        credential=OBOTokenCredential(obo_token)
    )

    try:
        blob_client = blob_service_client.get_blob_client(
            container=object_id,
            blob="user_story.txt"
        )
        return blob_client.download_blob().readall().decode("utf-8")
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"Story not found for user: {e}")
    

@app.get("/health")
async def health():
    """Provides a simple health endpoint"""
    return {"status": "healthy"}

@app.get("/story")
async def get_story(claims: dict = Depends(verify_token), credentials: HTTPAuthorizationCredentials = Depends(security)):
    object_id = get_user_object_id(claims)
    if not object_id:
        raise HTTPException(status_code=400, detail="No object ID found in token")
    
    # Get the OBO token so we can decode and return its claims
    obo_token = get_obo_token(credentials.credentials, ["https://storage.azure.com/user_impersonation"])
    if not obo_token:
        raise HTTPException(status_code=401, detail="Failed to acquire OBO token for Azure Storage")

    # Decode the OBO token claims without verification (already validated by Entra)
    obo_claims = jwt.decode(obo_token, options={"verify_signature": False})

    story = get_user_story(credentials.credentials, object_id)

    return {
        "story": story,
        "obo_token": {
            "header": jwt.get_unverified_header(obo_token),
            "payload": obo_claims
        }
    }
    
    return {"story": get_user_story(credentials.credentials, object_id)}
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8110)