import os
import re
import json
import requests
from firebase_admin import auth, db
from ..utils.logger import logger
from ..utils.error_handler import AppError

class AuthService:
    
    _INVALID_DB_CHARS = {'.', '#', '$', '[', ']', '/'}
    API_KEY = os.getenv("FIREBASE_API_KEY")

    @staticmethod
    def _is_valid_db_key(value: str) -> bool:
        if not value or not isinstance(value, str):
            return False
        v = value.strip()
        if v == "":
            return False
        return not any(c in v for c in AuthService._INVALID_DB_CHARS)

    @staticmethod
    def normalize_state(value):
        if not value:
            return None
        v = value.lower().strip()
        if v in ["on", "off"]:
            return v
        if v.isdigit() and 1 <= int(v) <= 5:
            return v
        return None

    @staticmethod
    def verify_token(token):
        if not token:
            raise AppError("Missing token", 401)
        try:
            # Remove Bearer if present
            token = token.replace("Bearer ", "")
            decoded = auth.verify_id_token(token)
            return decoded.get("uid")
        except Exception as e:
            logger.error(f"Token verification failed: {e}")
            raise AppError("Invalid or expired token", 401)

    @staticmethod
    def signup(email, password, name):
        try:
            user = auth.create_user(email=email, password=password, display_name=name)
            ref = db.reference(f"users/{user.uid}")
            ref.update({"email": email, "name": name, "venues": {}})
            logger.info(f"User signed up: {user.uid}")
            return {"uid": user.uid}
        except Exception as e:
            logger.error(f"Signup error: {e}")
            raise AppError(str(e), 400)

    @staticmethod
    def login(email, password):
        url = f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={AuthService.API_KEY}"
        payload = {"email": email, "password": password, "returnSecureToken": True}
        
        try:
            res = requests.post(url, json=payload)
            data = res.json()
            if "error" in data:
                raise AppError(data["error"]["message"], 400)
            return data
        except requests.RequestException as e:
            logger.error(f"Login request failed: {e}")
            raise AppError("Login failed due to network issue", 500)

    @staticmethod
    def refresh_token(refresh_token):
        if not refresh_token:
            raise AppError("Missing refresh token", 400)
            
        url = f"https://securetoken.googleapis.com/v1/token?key={AuthService.API_KEY}"
        payload = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token
        }
        
        try:
            res = requests.post(url, json=payload)
            data = res.json()
            
            if "error" in data:
                raise AppError(data["error"]["message"], 400)
                
            return {
                "idToken": data["id_token"],
                "refreshToken": data["refresh_token"],
                "expiresIn": data["expires_in"]
            }
        except requests.RequestException as e:
            logger.error(f"Token refresh failed: {e}")
            raise AppError("Token refresh failed due to network issue", 500)

    @staticmethod
    def get_profile(uid):
        try:
            ref = db.reference(f"users/{uid}")
            data = ref.get() or {}
            
            # Extract faults
            faults_value = ""
            venues = data.get("venues", {})
            for vname, vdata in venues.items():
                if isinstance(vdata, dict) and "faults" in vdata:
                    faults_value = vdata["faults"]
                    break
            
            return {
                "uid": uid,
                "email": data.get("email", ""),
                "name": data.get("name", ""),
                "venues": venues,
                "faults": faults_value
            }
        except Exception as e:
            logger.error(f"Get profile error: {e}")
            raise AppError("Unable to fetch profile", 500)

    @staticmethod
    def add_venue(uid, venue_name):
        if not AuthService._is_valid_db_key(venue_name):
            raise AppError("Invalid venue name", 400)
        
        try:
            parent_ref = db.reference(f"users/{uid}/venues")
            parent_ref.update({venue_name.strip(): {"__created": True}})
            
            # Verify write
            parent_val = parent_ref.get() or {}
            if venue_name.strip() not in parent_val:
                raise AppError("Venue creation failed (persistence check)", 500)
                
            logger.info(f"Venue added: {venue_name} for user {uid}")
            return {"venue": venue_name.strip()}
        except Exception as e:
            logger.error(f"Add venue error: {e}")
            raise AppError("Unable to create venue", 500)

    @staticmethod
    def add_device(uid, venue, device, state="off"):
        state = AuthService.normalize_state(state) or "off"
        
        if not AuthService._is_valid_db_key(venue) or not AuthService._is_valid_db_key(device):
            raise AppError("Invalid venue or device name", 400)

        try:
            ref = db.reference(f"users/{uid}/venues/{venue.strip()}")
            if ref.get() is None:
                raise AppError("Venue does not exist", 404)

            ref.update({device.strip(): state})
            logger.info(f"Device added: {device} to {venue} for user {uid}")
            return {"device": device.strip()}
        except AppError:
            raise
        except Exception as e:
            logger.error(f"Add device error: {e}")
            raise AppError("Unable to add device", 500)

    @staticmethod
    def update_device_state(uid, venue, device, value):
        new_state = AuthService.normalize_state(value)
        if new_state is None:
            raise AppError("Invalid device state; must be 'on', 'off', or '1-5'", 400)
            
        if not AuthService._is_valid_db_key(venue) or not AuthService._is_valid_db_key(device):
            raise AppError("Invalid venue or device name", 400)

        try:
            ref = db.reference(f"users/{uid}/venues/{venue.strip()}")
            ref.update({device.strip(): new_state})
            logger.info(f"Device state updated: {device} -> {new_state}")
            return {"value": new_state}
        except Exception as e:
            logger.error(f"Update device state error: {e}")
            raise AppError("Unable to update state", 500)

    @staticmethod
    def delete_venue(uid, venue):
        if not AuthService._is_valid_db_key(venue):
            raise AppError("Invalid venue name", 400)
            
        try:
            ref = db.reference(f"users/{uid}/venues/{venue.strip()}")
            ref.delete()
            logger.info(f"Venue deleted: {venue} for user {uid}")
            return {"venue": venue.strip()}
        except Exception as e:
            logger.error(f"Delete venue error: {e}")
            raise AppError("Unable to delete venue", 500)

    @staticmethod
    def delete_device(uid, venue, device):
        if not AuthService._is_valid_db_key(venue) or not AuthService._is_valid_db_key(device):
            raise AppError("Invalid venue or device name", 400)
            
        try:
            ref = db.reference(f"users/{uid}/venues/{venue.strip()}/{device.strip()}")
            ref.delete()
            logger.info(f"Device deleted: {device} from {venue} for user {uid}")
            return {"device": device.strip()}
        except Exception as e:
            logger.error(f"Delete device error: {e}")
            raise AppError("Unable to delete device", 500)

    @staticmethod
    def set_schedule(uid, venue, device, time_str, action):
        if not AuthService._is_valid_db_key(venue) or not AuthService._is_valid_db_key(device):
            raise AppError("Invalid venue or device name", 400)
            
        if not time_str or not re.match(r"^\d{2}:\d{2}$", time_str):
            raise AppError("Invalid time format (HH:MM required)", 400)
            
        action = AuthService.normalize_state(action)
        if action is None:
            raise AppError("Invalid action (must be on/off or 1-5)", 400)
            
        try:
            sched_ref = db.reference(f"users/{uid}/schedules/{venue}/{device}")
            sched_ref.set({
                "time": time_str,
                "action": action
            })
            logger.info(f"Schedule set: {venue}/{device} at {time_str} -> {action}")
            return {"message": "Schedule saved"}
        except Exception as e:
            logger.error(f"Set schedule error: {e}")
            raise AppError("Unable to save schedule", 500)

    @staticmethod
    def get_schedules(uid):
        try:
            ref = db.reference(f"users/{uid}/schedules")
            data = ref.get() or {}
            return data
        except Exception as e:
            logger.error(f"Get schedules error: {e}")
            raise AppError("Unable to fetch schedules", 500)

    @staticmethod
    def delete_schedule(uid, venue, device):
        if not AuthService._is_valid_db_key(venue) or not AuthService._is_valid_db_key(device):
            raise AppError("Invalid venue or device name", 400)
            
        try:
            ref = db.reference(f"users/{uid}/schedules/{venue}/{device}")
            ref.delete()
            logger.info(f"Schedule deleted: {venue}/{device}")
            return {"message": "Schedule deleted"}
        except Exception as e:
            logger.error(f"Delete schedule error: {e}")
            raise AppError("Unable to delete schedule", 500)

    @staticmethod
    def set_voice_key(uid, key):
        if not key:
            raise AppError("API key required", 400)
        try:
            ref = db.reference(f"users/{uid}/secure")
            ref.update({"gemini_key": key})
            logger.info(f"Voice key set for user {uid}")
            return {"message": "Key saved securely"}
        except Exception as e:
            logger.error(f"Set voice key error: {e}")
            raise AppError("Failed to save voice key", 500)

    @staticmethod
    def voice_key_exists(uid):
        try:
            secure = db.reference(f"users/{uid}/secure").get() or {}
            return bool(secure.get("gemini_key"))
        except Exception as e:
            logger.error(f"Check voice key error: {e}")
            raise AppError("Failed to check voice key", 500)

    @staticmethod
    def voice_command(uid, text):
        if not text:
            raise AppError("No text provided", 400)

        try:
            # Get API key
            secure = db.reference(f"users/{uid}/secure").get() or {}
            api_key = secure.get("gemini_key")
            if not api_key:
                raise AppError("No API key stored", 400)

            # Get context
            profile = db.reference(f"users/{uid}/venues").get() or {}
            venues = list(profile.keys())
            devices_map = {
                v: [d for d in profile[v].keys() if d not in ("__created", "faults")]
                for v in venues
            }

            payload = {
                "model": "gemini-2.0-flash",
                "contents": [{
                    "role": "user",
                    "parts": [{
                        "text": f"""
Allowed Venues: {json.dumps(venues)}
Allowed Devices: {json.dumps(devices_map)}

Convert this command into JSON:
{{"venue":"...", "device":"...", "value":"..."}}

Rules:
- Only use existing venue and device names
- Value must be "on", "off", or 1-5
- Support Tamil/English natural language
- Support ALL venue and ALL device handling
- If unknown, return null JSON
User command: "{text}"
Return STRICT JSON only.
"""
                    }]
                }]
            }

            res = requests.post(
                f"https://generativelanguage.googleapis.com/v1/models/gemini-2.0-flash:generateContent?key={api_key}",
                json=payload
            )
            res_json = res.json()
            
            try:
                raw = res_json["candidates"][0]["content"]["parts"][0]["text"].strip()
                raw = raw.replace("```json", "").replace("```", "")
                command_data = json.loads(raw)
            except (KeyError, IndexError, json.JSONDecodeError):
                logger.error(f"Gemini response parsing failed: {res_json}")
                raise AppError("Unable to parse Gemini response", 500)

            if not command_data.get("venue") or not command_data.get("device") or not command_data.get("value"):
                raise AppError("Not available in system", 400)

            # Execute
            db.reference(f"users/{uid}/venues/{command_data['venue']}").update({
                command_data["device"]: command_data["value"]
            })
            
            logger.info(f"Voice command executed: {command_data}")
            return {"message": "Action applied", **command_data}

        except AppError:
            raise
        except Exception as e:
            logger.error(f"Voice command error: {e}")
            raise AppError("Voice command processing failed", 500)
