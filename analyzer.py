import string
import secrets
import os

def load_breach_database(filepath="common_passwords.txt"):
    """Loads known bad passwords into a high-speed lookup set."""
    if not os.path.exists(filepath):
        print(f"\n[!] Warning: '{filepath}' not found. Dictionary attack check disabled.")
        return set()
        
    with open(filepath, "r", encoding="utf-8") as file:
        # We convert everything to lowercase to catch "Password" and "password" equally
        return set(line.strip().lower() for line in file)

def generate_secure_password(length=16):
    """Generates a cryptographically secure password."""
    alphabet = string.ascii_letters + string.digits + string.punctuation
    
    while True:
        password = ''.join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in password) and
            any(c.isupper() for c in password) and
            any(c.isdigit() for c in password) and
            any(c in string.punctuation for c in password)):
            return password

def assess_strength(password, breach_db):
    """Evaluates the password against complexity rules and threat databases."""
    score = 0
    feedback = []

    # --- THE DICTIONARY ATTACK CHECK ---
    # If the password is in the database, it instantly fails the audit.
    if password.lower() in breach_db:
        feedback.append("[CRITICAL] Password found in known breach database! Instant failure.")
        return 0, feedback 

    # 1. Check Length
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Password is too short (minimum 8 characters).")

    # 2. Check Uppercase
    if any(char.isupper() for char in password):
        score += 1
    else:
        feedback.append("Missing uppercase letters.")

    # 3. Check Lowercase
    if any(char.islower() for char in password):
        score += 1
    else:
        feedback.append("Missing lowercase letters.")

    # 4. Check Numbers
    if any(char.isdigit() for char in password):
        score += 1
    else:
        feedback.append("Missing numbers.")

    # 5. Check Symbols
    if any(char in string.punctuation for char in password):
        score += 1
    else:
        feedback.append("Missing special characters (e.g., !, @, #, $).")

    return score, feedback

def main():
    print("\n" + "="*45)
    print(" 🛡️  Enterprise Password Security Auditor  🛡️")
    print("="*45)
    
    # Load the threat intelligence data into RAM before the loop starts
    breach_db = load_breach_database()
    print(f"[*] Loaded {len(breach_db)} records from breach database.\n")
    
    while True:
        user_input = input("Enter a password to audit (or type 'quit' to exit): ")
        
        if user_input.lower() == 'quit':
            print("Stay secure. Goodbye!")
            break
            
        score, feedback = assess_strength(user_input, breach_db)
        
        # Display Results
        print(f"\n--- Audit Results ---")
        print(f"Security Score: {score}/5")
        
        if feedback:
            print("\nVulnerabilities found:")
            for item in feedback:
                # Highlight critical failures
                if "[CRITICAL]" in item:
                    print(f" ❌ {item}")
                else:
                    print(f" [-] {item}")
                
            print("\n[!] Recommendation: Replace this credential immediately.")
            replace = input("Generate a mathematically secure 16-character replacement? (y/n): ")
            if replace.lower() == 'y':
                new_pass = generate_secure_password()
                print(f"\n[+] Generated Credential: {new_pass}")
                print("[+] Action Required: Update system configuration and store in a secure vault.")
        else:
            print(" [+] Strong password! Compliant with complexity policies.")
            
        print("-" * 45 + "\n")

if __name__ == "__main__":
    main()