import time
from datetime import datetime
from firebase_admin import db

def run_scheduler():
    while True:
        now = datetime.now().strftime("%H:%M")
        users_ref = db.reference("users")
        users = users_ref.get() or {}

        for uid, user_data in users.items():
            schedules = user_data.get("schedules", {})
            venues = user_data.get("venues", {})

            for venue, schedule_devices in schedules.items():
                for device, sch in schedule_devices.items():
                    if sch.get("time") == now:
                        action = sch.get("action")
                        # Update device state
                        db.reference(f"users/{uid}/venues/{venue}/{device}").set(action)
                        print(f"Triggered: {uid} {venue} {device} -> {action}")

        time.sleep(60)  # check every minute

if __name__ == "__main__":
    from app import create_app
    from app.firebase import initialize_firebase
    
    # Initialize app context/firebase if needed by run_scheduler logic
    # Since run_scheduler uses firebase_admin.db, we need to ensure firebase is initialized.
    # The easiest way is to create the app which inits firebase, or just init firebase.
    # Let's use create_app to be consistent with environment loading.
    app = create_app(os.getenv("FLASK_ENV", "production"))
    with app.app_context():
        print("Starting Scheduler Worker...")
        run_scheduler()
