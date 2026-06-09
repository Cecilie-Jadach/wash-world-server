from flask import Flask, render_template, request, jsonify

##A UUID4 (Universally Unique Identifier Version 4) is a randomly generated number used as a unique identifier in software. 
#It follows a standardized 36-character string format consisting of 32 hexadecimal characters separated by hyphens
import uuid 

import time #Giver adgang til systemtid. Bruges til timestamps: int(time.time())

import x #importerer vores egen x.py

from datetime import timedelta #bruges den til at sætte JWT-tokenets levetid

#(Cross-Origin Resource Sharing) er en browser-sikkerhedsmekanisme 
#der som standard blokerer requests fra et andet domæne end serveren. 
#Siden din React-frontend (localhost:3000) kalder din Flask-backend (127.0.0.1), 
#ville browseren blokere det uden CORS. CORS(app) tillader alle origins.
from flask_cors import CORS

#Et debug-bibliotek der er et alternativ til print()
from icecream import ic
ic.configureOutput(prefix=f"_____ | ", includeContext=True)

#Bruges til sikker håndtering af passwords
#generate_password_hash("mit_password") hasher passwordet med bcrypt/scrypt så det aldrig gemmes i klartekst.
from werkzeug.security import generate_password_hash
#check_password_hash verificerer om et indtastet password matcher det gemte hash — uden at skulle "unhash" det
from werkzeug.security import check_password_hash

#Fire ting fra JWT-biblioteket:
#JWTManager initialiserer JWT-funktionaliteten på din app
#create_access_token(identity=user_id) genererer et signeret JWT-token ved login
#jwt_required() er en decorator der beskytter en route — kalder man den uden gyldigt token får man 401
#get_jwt_identity() udtrækker bruger-id'et fra tokenet inde i en beskyttet route
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity

app = Flask(__name__)
CORS(app)  # allows everything

#JWT_SECRET_KEY er nøglen der bruges til at signere tokens
app.config["JWT_SECRET_KEY"] = "super-secret-key"

#JWT_ACCESS_TOKEN_EXPIRES sætter levetiden til 1 time via timedelta
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)

#JWTManager(app) binder det hele til din Flask-app
jwt = JWTManager(app)

#######################  LOGIN 
@app.post("/api-login")
def login():
    #Alt det "glade scenarie" ligger i try-blokken. Hvis noget fejler, hoppes ned i except
    try:
        #Henter email og password fra request-body og validerer dem. 
        #Hvis de ikke er gyldige, kastes en exception og vi hopper til except
        user_email = x.validate_email( request.form.get("email", "") )
        user_password = x.validate_user_password( request.form.get("password", "") )

        #åbner en forbindelse til databasen og en cursor
        #cursoren er det værktøj man bruger til at eksekvere SQL-forespørgsler.
        db, cursor = x.db()

        #SQL-forespørgsel der søger efter en bruger med den givne email. 
        #%s er en placeholder der erstattes med user_email – det forhindrer SQL injection.
        q = "SELECT * FROM users WHERE user_email = %s"
        cursor.execute(q, (user_email,))

        #Henter den første (og eneste) række fra resultatet. Hvis ingen bruger findes, er row None
        row = cursor.fetchone()

        #Hvis ingen bruger blev fundet, returneres en 401-fejl. 
        #Bemærk at beskeden er den samme som ved forkert password – det er bevidst, så man ikke kan gætte om en email eksisterer.
        if not row:
            return jsonify({"error": "Wrong email or password"}), 401
        
        #Sammenligner det indtastede password med det hashede password i databasen. 
        #Passwords gemmes aldrig i klartekst – check_password_hash håndterer sammenligningen sikkert.
        if not check_password_hash(row["user_password"], user_password):
            return jsonify({"error": "Wrong email or password"}), 401

        #Tjekker om brugeren har bekræftet sin email. 
        #Hvis user_verified_at er 0, er emailen ikke bekræftet endnu.
        if row["user_verified_at"] == 0:
            return jsonify({"error": "Please verify your email before logging in"}), 401

        access_token = create_access_token(identity=row["user_pk"])
        return jsonify(access_token=access_token), 200

    except Exception as ex: 
        #Fanger alle fejl. 
        #ic(ex) printer fejlen til konsollen (fra icecream-biblioteket) – bruges til debugging.
        ic(ex)

        #Hvis fejlen kom fra validate_email, returneres en 400-fejl.
        if "company_exception email" in str(ex):
            return jsonify({"error": "Invalid credentials"}), 400

        #Hvis fejlen kom fra validate_user_password, returneres en beskrivende fejl om password-længde.
        if "company_exception user_password" in str(ex):
            return jsonify({"error": f"Password must be {x.USER_PASSWORD_MIN} to {x.USER_PASSWORD_MAX} characters"}), 400
        
        #Hvis det er en ukendt fejl, returneres en generisk 500-fejl.
        return jsonify({"error": "System under maintenance."}),500
        
        #finally kører altid – uanset om det gik godt eller skidt. 
        #Her lukkes databaseforbindelsen så den ikke bliver ved med at ligge åben
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## PROFILE
@app.get("/profile")
@jwt_required()
def show_profile():
    try:
        user_pk = get_jwt_identity()

        db, cursor = x.db()
        q = "SELECT * FROM users WHERE user_pk = %s"
        cursor.execute(q, (user_pk,))
        row = cursor.fetchone()

        if not row:
            return jsonify({"error": "User not found"}), 404
        
        user = {
            "user_email": row["user_email"],
            "user_phone": row["user_phone"],
            "user_membership": row["user_membership"],
            "user_primary_location": row["user_primary_location"],
            "membership_pause_months": row["membership_pause_months"],
            "membership_paused_at": row["membership_paused_at"],
            "membership_reactivated_at": row["membership_reactivated_at"],
            "membership_updated_at": row["membership_updated_at"],
            }
        
        return jsonify(user), 200
    except Exception as ex: 
        ic(ex)
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## LOCATIONS
@app.get("/locations")
def show_locations():
    try:
        db, cursor = x.db()
        #NOTE: https://www.w3schools.com/sql/sql_join_inner.asp
        #NOTE: Inner join kombinerer rækker fra to tabeller, hvor der er et match på en fælles kolonne 
        #NOTE: Så vi vælger alt fra wash_world_locations, da vi også skal bruge information, fra de andre kolonner/rækker, og 
                #busyness_status fra tabellen location_busyness og bruger inner join til at kombinere location_busyness_fk
                #og busyness_fk, som matcher hinanden. Hermed, at vi derfra få busyness_status på de forskellige lokationer ud fra
                #vores to kolonner, som matcher hinanden. 
        q = """
            SELECT wash_world_locations.*, location_busyness.busyness_status 
            FROM wash_world_locations 
            INNER JOIN location_busyness ON wash_world_locations.location_busyness_fk = location_busyness.busyness_pk
            ORDER BY location_name ASC
            """
        cursor.execute(q, ())
        rows = cursor.fetchall()

        locations = []
        for row in rows:
            location = {
            "location_name": row["location_name"],
            "location_address": row["location_address"],
            "location_postal_code": row["location_postal_code"],
            "location_city": row["location_city"],
            "location_washrooms": row["location_washrooms"],
            "location_self_washing": row["location_self_washing"],
            "location_operation_status": row["location_operation_status"],
            "location_operation_status_message": row["location_operation_status_message"],
            "latitude": row["latitude"],
            "longitude": row["longitude"],
            "busyness_status": row["busyness_status"]
            }
            locations.append(location)

        return jsonify({"locations": locations}), 200
    except Exception as ex:
        ic(ex)
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## SIGN UP
@app.post("/api-sign-up")
def sign_up():
    try:
        user_membership = request.form.get("membership", "")
        user_email = x.validate_email( request.form.get("email", "") )
        user_confirm_email = request.form.get("confirm_email", "").strip()
        user_password = x.validate_user_password( request.form.get("password", "") )
        user_confirm_password = request.form.get("confirm_password", "").strip()
        user_hashed_password = generate_password_hash(user_password)
        user_phone = x.validate_user_phone( request.form.get("phone", "") )
        user_license_plate = x.validate_user_license_plate( request.form.get("license_plate", "") )
        user_primary_location = request.form.get("primary_location", "")
        user_payment_method = request.form.get("payment", "")

        access_to_all_washes = 1 if request.form.get("access_to_all_washes") == "1" else 0
        terms_accepted = 1 if request.form.get("terms_accepted") == "1" else 0
        offers_accepted = 1 if request.form.get("offers_accepted") == "1" else 0

        membership_created_at = int(time.time())
        user_created_at = int(time.time())
        membership_paused_at = 0
        membership_reactivated_at = 0
        membership_pause_months = 0
        membership_updated_at = 0
        user_reset_password_key_requested_at = 0

        if not user_membership:
            return jsonify({"error": "Membership is required"}), 400

        if user_confirm_email != user_email:
            return jsonify({"error": "Emails does not match"}), 400

        if user_confirm_password != user_password:
            return jsonify({"error": "Passwords does not match"}), 400
        
        if not terms_accepted:
            return jsonify({"error": "Accepted terms is required"}), 400

        if not user_payment_method:
            return jsonify({"error": "Payment method is required"}), 400
        
        user_pk = uuid.uuid4().hex
        user_verification_key = uuid.uuid4().hex
        user_reset_password_key = uuid.uuid4().hex

        db, cursor = x.db()
        q_user = "INSERT INTO users VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s )"
        cursor.execute(q_user, (user_pk, user_email, user_membership, user_hashed_password, user_phone, user_primary_location, access_to_all_washes, terms_accepted, offers_accepted, user_payment_method, user_verification_key, 0, user_reset_password_key, membership_created_at, user_created_at, membership_pause_months, membership_paused_at, membership_reactivated_at, membership_updated_at, user_reset_password_key_requested_at))

        q_license = "INSERT INTO license_plates VALUES (%s, %s)"
        cursor.execute(q_license, (user_pk, user_license_plate))
        #db.commit(): gør handlingen permanent 
        db.commit()

        html = render_template("email_welcome.html", user_verification_key=user_verification_key)

        x.send_email("Wash World - Aktivér dit medlemsskab", html)

        return render_template("page_confirm_email.html", user_email=user_email)
    except Exception as ex: 
        ic(ex)

        if not user_membership:
            return jsonify({"error": "Membership is required"}), 400

        if "company_exception email" in str(ex):
            return jsonify({"error": "Invalid credentials"}), 400

        if "company_exception user_password" in str(ex):
            return jsonify({"error": f"Password must be between {x.USER_PASSWORD_MIN} and {x.USER_PASSWORD_MAX} characters"}) , 400
        
        if "company_exception user_phone" in str(ex):
            return jsonify({"error": f"Phonenumber must be {x.USER_PHONE} characters"}), 400

        if "company_exception license_plate" in str(ex):
            return jsonify({"error": "License plate must consist of 2 letters followed by 5 numbers (e.g. AB12345)"}), 400
        
        if "Duplicate entry" in str(ex) and "user_email" in str(ex):
            return jsonify({"error": "E-mail already exist"}), 400

        if "Duplicate entry" in str(ex) and "user_phone" in str(ex):
            return jsonify({"error": "Phonenumber already exist"}), 400
        
        if "Duplicate entry" in str(ex) and "license_plate" in str(ex):
            return jsonify({"error": "License plate already exist"}), 400
        
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## VERIFY KEY
@app.get("/verify/<key>")
def verify_account(key): 
    try:
        user_verification_key = x.validate_uuid4(key)
        user_verified_at = int(time.time())

        db, cursor = x.db()
        q = """
        UPDATE users 
        SET user_verified_at=%s
        WHERE `user_verification_key`=%s AND user_verified_at = 0
        """
        cursor.execute(q,(user_verified_at, user_verification_key))
        db.commit()

        if cursor.rowcount == 0:
            return jsonify({"message": "User is already verified"}), 200

        return jsonify({"message": "Welcome to Wash World. You are now verified."}), 200
    except Exception as ex: 
        ic(ex)

        if "company_exception uuid invalid" in str(ex):
            return jsonify({"error": "Invalid key"}), 400

        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## FORGOT PASSWORD
@app.post("/api-forgot-password")
def forgot_password():
    try:
        user_email = x.validate_email( request.form.get("email", "") )
        user_reset_password_key_requested_at = int(time.time())

        db, cursor = x.db()
        q = "SELECT user_reset_password_key AS 'key' FROM users WHERE user_email = %s"
        cursor.execute(q,(user_email,))
        row = cursor.fetchone()
        
        if not row:
            return jsonify({"error": "E-mail does not exist"}), 400

        q = "UPDATE users SET user_reset_password_key_requested_at=%s WHERE user_email=%s"
        cursor.execute(q,(user_reset_password_key_requested_at, user_email))
        db.commit()

        html = render_template("email_forgot_password.html", user_reset_password_key=row["key"])

        x.send_email("Wash World - Nulstil din adgangskode", html)

        return jsonify({"message": "Check your email"}),200

    except Exception as ex:
        ic(ex)

        if "company_exception email" in str(ex):
            return jsonify({"error": "Invalid credentials"}), 400
        
        return jsonify({"error": str(ex)}), 500
    finally: 
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## RESET PASSWORD<KEY>
#En GET-route med en dynamisk del i URL'en. 
#<key> betyder at hvad end der står efter /reset-password/ i URL'en, bliver sendt ind i funktionen som parameteren key
@app.get("/reset-password/<key>")
def show_reset_password(key): 
    try:
        #Validerer at key har det rigtige format – en UUID4 er en bestemt type unik streng. 
        #Det forhindrer at nogen sender mærkelige værdier i URL'en
        key = x.validate_uuid4(key)

        #Åbner databasen og søger efter en bruger hvor user_reset_password_key matcher den key der kom ind i URL'en. 
        #Kun de to kolonner hentes da det er de eneste der er brug for.
        db, cursor = x.db()
        q = """SELECT user_reset_password_key, user_reset_password_key_requested_at
            FROM users 
            WHERE user_reset_password_key = %s"""
        cursor.execute(q,(key,))
        row = cursor.fetchone()

        #Hvis ingen bruger har den nøgle, returneres en fejl.
        if not row: 
            return jsonify({"error": "Ups..."}), 400
        
        #Tjekker om linket er udløbet. int(time.time()) er det nuværende tidspunkt i sekunder. 
        #Trækker du tidspunktet fra da linket blev oprettet fra, får du hvor mange sekunder der er gået. 
        #Hvis det er større end RESET_PASSWORD_EXPIRY (f.eks. 3600 sekunder = 1 time), er linket udløbet.
        if int(time.time()) - row["user_reset_password_key_requested_at"] > x.RESET_PASSWORD_EXPIRY:
            return jsonify({"error": "Password reset link has expired"}), 400

        #Hvis alt er i orden returneres en 200 med en besked og nøglen
        #frontend kan så bruge nøglen til at lave det faktiske password-reset bagefter.
        return jsonify({"message": "Reset your password", "key": key}), 200
    except Exception as ex: 
        ic(ex)
        if "company_exception uuid invalid" in str(ex):
            return jsonify({"error": "Invalid key"}), 400

        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## RESET PASSWORD
@app.post("/api-reset-password")
def reset_password():
    try:
        user_password = x.validate_user_password(request.form.get("password", ""))
        confirm_password = request.form.get("confirm-password", "").strip()
        
        if confirm_password != user_password:
            return jsonify({"error": "Passwords does not match"}), 400
        
        key = x.validate_uuid4(request.form.get("key", ""))

        user_hashed_password = generate_password_hash(user_password)

        db, cursor = x.db()

        q = "UPDATE users SET user_password = %s WHERE user_reset_password_key = %s"
        cursor.execute(q, (user_hashed_password, key))
        db.commit()

        return jsonify({"message": "Password changed, please login"}), 200

    except Exception as ex:
        ic(ex)
        if "company_exception user_password" in str(ex):
            return jsonify({"error": f"Password must be {x.USER_PASSWORD_MIN} to {x.USER_PASSWORD_MAX} characters"}), 400

        return jsonify({"error": "System under maintenance"}), 500
    finally: 
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## PAUSE MEMBERSHIP
@app.patch("/api-pause-membership")
@jwt_required()
def pause_membership():
    try:
        user_pk = get_jwt_identity()
        membership_pause_months = request.json.get("membership_pause_months", 0)

        if membership_pause_months not in [1, 2, 3]:
            return jsonify({"error": "Choose 1, 2 or 3 months"}), 400

        membership_paused_at = int(time.time())

        db, cursor = x.db() 
        q = """UPDATE users 
                SET membership_paused_at = %s, membership_pause_months = %s, membership_reactivated_at = 0 
                WHERE user_pk = %s"""
        cursor.execute(q,(membership_paused_at, membership_pause_months, user_pk))
        db.commit()

        return jsonify({"message": "Membership is paused"}), 200
    except Exception as ex: 
        ic(ex)
        return jsonify({"error": "System under maintenance"}), 500
    finally: 
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## REACTIVATE MEMBERSHIP
@app.patch("/api-reactivate-membership") 
@jwt_required()
def reactivate_membership():
    try:
        user_pk = get_jwt_identity()
        membership_reactivated_at = int(time.time())

        db, cursor = x.db() 
        q = """UPDATE users 
                SET membership_paused_at = 0, membership_reactivated_at = %s, membership_pause_months = 0 
                WHERE user_pk = %s"""
        cursor.execute(q,(membership_reactivated_at, user_pk))
        db.commit()

        return jsonify({"message": "Membership reactivated"}), 200
    except Exception as ex: 
        ic(ex)
        return jsonify({"error": "System under maintenance"}), 500
    finally: 
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## LICENSE PLATES
@app.get("/license-plates")
@jwt_required()
def show_license_plates():
    try:
        user_pk = get_jwt_identity()
        if not user_pk: return jsonify({"error": "Unauthorized"}), 401

        db, cursor = x.db()
        q = "SELECT * FROM license_plates WHERE user_fk = %s"
        cursor.execute(q, (user_pk,))
        rows = cursor.fetchall()

        #list comprehension
        license_plates = []
        for row in rows:
            license_plates.append(dict(row))

        return jsonify({"license_plates": license_plates}), 200
    except Exception as ex:
        ic(ex)
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## ADD LICENSE PLATE
@app.post("/api-add-license-plate")
@jwt_required()
def add_license_plate():
    try:
        user_pk = get_jwt_identity()
        license_plate = x.validate_user_license_plate(request.json.get("license_plate", ""))

        db, cursor = x.db()
        q = "INSERT INTO license_plates VALUES (%s, %s)"
        cursor.execute(q, (user_pk, license_plate))
        db.commit()

        return jsonify({"message": "License plate added"}), 201
    except Exception as ex:
        ic(ex)
        if "company_exception license_plate" in str(ex):
            return jsonify({"error": "The license plate must consist of 2 letters followed by 5 numbers (e.g. AB12345)"}), 400
        if "Duplicate entry" in str(ex):
            return jsonify({"error": "License plate already exists"}), 400
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## DELETE LICENSE PLATE
@app.delete("/api-delete-license-plate/<plate>")
@jwt_required()
def delete_license_plate(plate):
    try:
        user_pk = get_jwt_identity()
        plate = x.validate_user_license_plate(plate)

        db, cursor = x.db()
        q = "DELETE FROM license_plates WHERE user_license_plate = %s AND user_fk = %s"
        cursor.execute(q, (plate, user_pk))
        db.commit()

        if cursor.rowcount == 0:
            return jsonify({"error": "License plate not found"}), 404

        return jsonify({"message": "License plate deleted"}), 200
    except Exception as ex:
        ic(ex)
        if "company_exception license_plate" in str(ex):
            return jsonify({"error": "The license plate must consist of 2 letters followed by 5 numbers (e.g. AB12345)"}), 400
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## UPDATE MEMBERSHIP
@app.patch("/api-update-membership")
@jwt_required()
def update_membership():
    try:
        user_pk = get_jwt_identity()

        #To tomme lister der bruges til at bygge SQL-forespørgslen dynamisk. 
        #parts samler kolonne-opdateringer som strenge, values samler de tilhørende værdier.
        parts = []
        values = []
        
        #Henter user_membership fra request-body (JSON). 
        #membership_updated_at sættes til det nuværende tidspunkt i sekunder.
        user_membership = request.json.get("user_membership", "")
        membership_updated_at = int(time.time())

        #Hvis frontend sendte en ny membership-værdi, tilføjes den til parts og values. 
        #Hvis ikke, springes den over – det er det der gør forespørgslen dynamisk.
        if user_membership:
            parts.append("user_membership = %s")
            values.append(user_membership)

            parts.append("membership_updated_at = %s")
            values.append(membership_updated_at)
        
        #Samler parts-listen til én streng. Hvis parts indeholder to elementer bliver det f.eks.:"user_membership = %s, membership_updated_at = %s"
        partial_query = ", ".join(parts)

        if not parts: return jsonify({"error": "Nothing to update"}), 400

        #Tilføjer user_pk til sidst i values – det matcher WHERE user_pk = %s i SQL-forespørgslen nedenfor.
        values.append(user_pk)

        db, cursor = x.db()
        q = f"""
            UPDATE users
            SET	{partial_query}
            WHERE user_pk = %s
        """
        cursor.execute(q, values)
        db.commit()

        return jsonify({"message": "Your membership has been updated"}), 200

    except Exception as ex: 
        ic(ex)
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## UPDATE USER
@app.patch("/api-update-user")
@jwt_required()
def update_user():
    try:
        user_pk = get_jwt_identity()

        parts = []
        values = []

        if "email" in request.json:
            user_email = x.validate_email(request.json.get("email", ""))
            parts.append("user_email = %s")
            values.append(user_email)

        if "phone" in request.json:
            user_phone = x.validate_user_phone(request.json.get("phone", ""))
            parts.append("user_phone = %s")
            values.append(user_phone)

        if "primary_location" in request.json:
            user_primary_location = request.json.get("primary_location", "").strip()
            if not user_primary_location:
                return jsonify({"error": "Primary location is required"}), 400
            parts.append("user_primary_location = %s")
            values.append(user_primary_location)

        if not parts:
            return jsonify({"error": "Nothing to update"}), 400

        values.append(user_pk)
        partial_query = ", ".join(parts)

        db, cursor = x.db()
        q = f"UPDATE users SET {partial_query} WHERE user_pk = %s"
        cursor.execute(q, values)
        db.commit()

        return jsonify({"message": "User updated"}), 200

    except Exception as ex:
        ic(ex)
        if "company_exception email" in str(ex):
            return jsonify({"error": "Invalid email"}), 400
        if "company_exception user_phone" in str(ex):
            return jsonify({"error": f"Phonenumber must be {x.USER_PHONE} characters"}), 400
        if "Duplicate entry" in str(ex) and "user_email" in str(ex):
            return jsonify({"error": "E-mail already exists"}), 400
        if "Duplicate entry" in str(ex) and "user_phone" in str(ex):
            return jsonify({"error": "Phonenumber already exists"}), 400
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## DELETE USER
@app.delete("/api-delete-user")
@jwt_required()
def delete_user():
    try:
        user_pk = get_jwt_identity()

        db, cursor = x.db()

        q = "DELETE FROM license_plates WHERE user_fk = %s"
        cursor.execute(q, (user_pk,))

        q = "DELETE FROM users WHERE user_pk = %s"
        cursor.execute(q, (user_pk,))
        db.commit()

        if cursor.rowcount == 0:
            return jsonify({"error": "User not found"}), 404

        return jsonify({"message": "User deleted"}), 200
    except Exception as ex:
        ic(ex)
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## TOGGLE OFFERS (NOTIFICATIONS)
@app.patch("/api-toggle-offers")
@jwt_required()
def toggle_offers():
    try:
        user_pk = get_jwt_identity()

        db, cursor = x.db()
        q = "UPDATE users SET offers_accepted = NOT offers_accepted WHERE  user_pk = %s"
        cursor.execute(q,(user_pk,))
        db.commit()

        q = "SELECT offers_accepted FROM users WHERE user_pk= %s"
        cursor.execute(q,(user_pk,))
        row = cursor.fetchone()

        return jsonify({"offers_accepted": row["offers_accepted"]}), 200

    except Exception as ex: 
        return jsonify({"error": "System under maintenance"}), 500
    finally: 
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()

############################## GET TOGGLE OFFERS (NOTIFICATIONS)
@app.get("/api-get-offers")
@jwt_required()
def get_offers():
    try:
        user_pk = get_jwt_identity()

        db, cursor = x.db()
        q = "SELECT offers_accepted FROM users WHERE user_pk = %s"
        cursor.execute(q,(user_pk,))
        row = cursor.fetchone()

        return jsonify({"offers_accepted": row["offers_accepted"]}), 200
    except Exception as ex:
        return jsonify({"error": "System under maintenance"}), 500
    finally:
        if "cursor" in locals(): cursor.close()
        if "db" in locals(): db.close()