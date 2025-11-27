from flask import Blueprint, request, jsonify
from ..services.auth_service import AuthService
from ..utils.response import success_response, error_response
from ..utils.error_handler import AppError
from functools import wraps

auth_bp = Blueprint("auth", __name__)

def get_uid():
    token = request.headers.get("Authorization", "")
    return AuthService.verify_token(token)

def require_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        try:
            uid = get_uid()
            return f(uid, *args, **kwargs)
        except AppError as e:
            # Return error in original format for compatibility
            return jsonify({"error": e.message}), e.status_code
        except Exception as e:
            return jsonify({"error": "Unauthorized"}), 401
    return decorated_function

@auth_bp.route("/signup", methods=["POST"])
def signup():
    data = request.json or {}
    try:
        result = AuthService.signup(data.get("email"), data.get("password"), data.get("name", ""))
        return jsonify(result), 200
    except AppError as e:
        return jsonify({"error": e.message}), e.status_code

@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.json or {}
    try:
        result = AuthService.login(data.get("email"), data.get("password"))
        return jsonify(result), 200
    except AppError as e:
        return jsonify({"error": e.message}), e.status_code

@auth_bp.route("/refresh", methods=["POST"])
def refresh():
    data = request.json or {}
    try:
        result = AuthService.refresh_token(data.get("refreshToken"))
        return jsonify(result), 200
    except AppError as e:
        return jsonify({"error": e.message}), e.status_code

@auth_bp.route("/profile", methods=["GET"])
@require_auth
def profile(uid):
    result = AuthService.get_profile(uid)
    return jsonify(result), 200

@auth_bp.route("/add_venue", methods=["POST"])
@require_auth
def add_venue(uid):
    data = request.json or {}
    result = AuthService.add_venue(uid, data.get("venue"))
    return jsonify({"message": "Venue added", **result}), 200

@auth_bp.route("/add_device", methods=["POST"])
@require_auth
def add_device(uid):
    data = request.json or {}
    result = AuthService.add_device(uid, data.get("venue"), data.get("device"), data.get("state", "off"))
    return jsonify({"message": "Device added", **result}), 200

@auth_bp.route("/device_state", methods=["POST"])
@require_auth
def device_state(uid):
    data = request.json or {}
    result = AuthService.update_device_state(uid, data.get("venue"), data.get("device"), data.get("value"))
    return jsonify({"message": "Updated", **result}), 200

@auth_bp.route("/delete_venue", methods=["DELETE"])
@require_auth
def delete_venue(uid):
    data = request.json or {}
    result = AuthService.delete_venue(uid, data.get("venue"))
    return jsonify({"message": "Venue deleted", **result}), 200

@auth_bp.route("/delete_device", methods=["DELETE"])
@require_auth
def delete_device(uid):
    data = request.json or {}
    result = AuthService.delete_device(uid, data.get("venue"), data.get("device"))
    return jsonify({"message": "Device deleted", **result}), 200

@auth_bp.route("/set_schedule", methods=["POST"])
@require_auth
def set_schedule(uid):
    data = request.json or {}
    result = AuthService.set_schedule(
        uid, 
        data.get("venue"), 
        data.get("device"), 
        data.get("time"), 
        data.get("action")
    )
    return jsonify(result), 200

@auth_bp.route("/get_schedules", methods=["GET"])
@require_auth
def get_schedules(uid):
    result = AuthService.get_schedules(uid)
    return jsonify({"schedules": result}), 200

@auth_bp.route("/delete_schedule", methods=["DELETE"])
@require_auth
def delete_schedule(uid):
    data = request.json or {}
    result = AuthService.delete_schedule(uid, data.get("venue"), data.get("device"))
    return jsonify(result), 200

@auth_bp.route("/set_voice_key", methods=["POST"])
@require_auth
def set_voice_key(uid):
    data = request.json or {}
    result = AuthService.set_voice_key(uid, data.get("apiKey"))
    return jsonify(result), 200

@auth_bp.route("/voice_key_exists", methods=["GET"])
@require_auth
def voice_key_exists(uid):
    exists = AuthService.voice_key_exists(uid)
    return jsonify({"exists": exists}), 200

@auth_bp.route("/voice_command", methods=["POST"])
@require_auth
def voice_command(uid):
    data = request.json or {}
    result = AuthService.voice_command(uid, data.get("text"))
    return jsonify(result), 200
