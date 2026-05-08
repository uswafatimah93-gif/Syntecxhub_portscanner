import os
import json
import hashlib
import random
import string
from getpass import getpass
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


class PasswordManager:

    def __init__(self):

        self.database_file = "passwords.json"

        # Create database if not exists
        if not os.path.exists(self.database_file):

            default_data = {
                "master_password": self.hash_password("admin123"),
                "data": ""
            }

            with open(self.database_file, "w") as file:
                json.dump(default_data, file, indent=4)

            print("Default Master Password: admin123")

        self.login()


    # SHA-256 hashing
    def hash_password(self, password):

        return hashlib.sha256(password.encode()).hexdigest()


    # Login system
    def login(self):

        with open(self.database_file, "r") as file:
            db = json.load(file)

        stored_hash = db["master_password"]

        for _ in range(3):

            master_password = getpass("Enter Master Password: ")

            if self.hash_password(master_password) == stored_hash:

                self.master_password = master_password

                # AES-256 key
                self.key = hashlib.sha256(
                    master_password.encode()
                ).digest()

                print("\nLogin Successful")

                self.menu()

                return

            else:
                print("Incorrect Password")

        print("Too many failed attempts")
        exit()


    # Encrypt data using AES-CBC
    def encrypt_data(self, plaintext):

        iv = get_random_bytes(16)

        cipher = AES.new(
            self.key,
            AES.MODE_CBC,
            iv
        )

        ciphertext = cipher.encrypt(
            pad(plaintext.encode(), AES.block_size)
        )

        return (iv + ciphertext).hex()


    # Decrypt data
    def decrypt_data(self, encrypted_data):

        if encrypted_data == "":
            return ""

        encrypted_data = bytes.fromhex(encrypted_data)

        iv = encrypted_data[:16]

        ciphertext = encrypted_data[16:]

        cipher = AES.new(
            self.key,
            AES.MODE_CBC,
            iv
        )

        plaintext = unpad(
            cipher.decrypt(ciphertext),
            AES.block_size
        )

        return plaintext.decode()


    # Load credentials
    def load_credentials(self):

        with open(self.database_file, "r") as file:
            db = json.load(file)

        encrypted_data = db["data"]

        if encrypted_data == "":
            return []

        decrypted = self.decrypt_data(encrypted_data)

        return json.loads(decrypted)


    # Save credentials
    def save_credentials(self, credentials):

        plaintext = json.dumps(credentials)

        encrypted = self.encrypt_data(plaintext)

        with open(self.database_file, "r") as file:
            db = json.load(file)

        db["data"] = encrypted

        with open(self.database_file, "w") as file:
            json.dump(db, file, indent=4)


    # Add credential
    def add_credential(self):

        website = input("Website: ")
        username = input("Username/Email: ")
        password = getpass("Password: ")

        credentials = self.load_credentials()

        credentials.append({
            "website": website,
            "username": username,
            "password": password
        })

        self.save_credentials(credentials)

        print("Credential Added Successfully")


    # Retrieve credentials
    def retrieve_credentials(self):

        credentials = self.load_credentials()

        if not credentials:

            print("No credentials found")
            return

        for i, cred in enumerate(credentials, start=1):

            print("\n----------------------")
            print(f"Record #{i}")
            print("----------------------")
            print(f"Website : {cred['website']}")
            print(f"Username: {cred['username']}")
            print(f"Password: {cred['password']}")


    # Search credentials
    def search_credentials(self):

        keyword = input(
            "Enter website to search: "
        ).lower()

        credentials = self.load_credentials()

        found = False

        for cred in credentials:

            if keyword in cred["website"].lower():

                found = True

                print("\n----------------------")
                print(f"Website : {cred['website']}")
                print(f"Username: {cred['username']}")
                print(f"Password: {cred['password']}")

        if not found:
            print("No matching credentials found")


    # Delete credentials
    def delete_credential(self):

        website = input(
            "Enter website to delete: "
        ).lower()

        credentials = self.load_credentials()

        new_credentials = []

        found = False

        for cred in credentials:

            if cred["website"].lower() != website:

                new_credentials.append(cred)

            else:
                found = True

        self.save_credentials(new_credentials)

        if found:
            print("Credential Deleted")

        else:
            print("Website not found")


    # Generate strong password
    def generate_password(self):

        characters = (
            string.ascii_letters +
            string.digits +
            string.punctuation
        )

        password = "".join(
            random.choice(characters)
            for _ in range(16)
        )

        print("\nGenerated Password:")
        print(password)


    # Change master password
    def change_master_password(self):

        current = getpass(
            "Current Master Password: "
        )

        if self.hash_password(current) != self.hash_password(self.master_password):

            print("Incorrect current password")
            return

        new_password = getpass(
            "New Master Password: "
        )

        confirm = getpass(
            "Confirm New Password: "
        )

        if new_password != confirm:

            print("Passwords do not match")
            return

        credentials = self.load_credentials()

        self.master_password = new_password

        self.key = hashlib.sha256(
            new_password.encode()
        ).digest()

        with open(self.database_file, "r") as file:
            db = json.load(file)

        db["master_password"] = self.hash_password(
            new_password
        )

        plaintext = json.dumps(credentials)

        db["data"] = self.encrypt_data(
            plaintext
        )

        with open(self.database_file, "w") as file:
            json.dump(db, file, indent=4)

        print("Master Password Changed Successfully")


    # Menu
    def menu(self):

        while True:

            print("\n===== PASSWORD MANAGER =====")
            print("[1] Add Credential")
            print("[2] Retrieve Credentials")
            print("[3] Search Credential")
            print("[4] Delete Credential")
            print("[5] Generate Password")
            print("[6] Change Master Password")
            print("[7] Exit")

            choice = input("Enter Choice: ")

            if choice == "1":
                self.add_credential()

            elif choice == "2":
                self.retrieve_credentials()

            elif choice == "3":
                self.search_credentials()

            elif choice == "4":
                self.delete_credential()

            elif choice == "5":
                self.generate_password()

            elif choice == "6":
                self.change_master_password()

            elif choice == "7":

                print("exit")
                break

            else:
                print("Invalid Choice")


# Run Program
PasswordManager()