import os
import json
import firebase_admin
from firebase_admin import credentials
from .utils.logger import logger

def initialize_firebase():
    """Initialize Firebase Admin SDK safely using ENV variable"""
    # Get JSON string from environment
    service_account_json = os.getenv("FIREBASE_SERVICE_ACCOUNT")
    db_url = os.getenv("DATABASE_URL")

    if not service_account_json or not db_url:
        logger.critical("Missing Firebase service account JSON or Database URL in environment variables.")
        raise ValueError("Missing Firebase configuration.")

    try:
        # Convert JSON string to dict
        service_account_dict = json.loads(service_account_json)

        # Initialize firebase only once
        if not firebase_admin._apps:
            cred = credentials.Certificate(service_account_dict)
            firebase_admin.initialize_app(cred, {"databaseURL": db_url})
            logger.info("Firebase initialized successfully.")

    except Exception as e:
        logger.critical(f"Failed to initialize Firebase: {e}")
        raise e
