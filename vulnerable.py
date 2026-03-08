import sqlite3

def setup_db():
    conn = sqlite3.connect('database.sqlite')
    cursor = conn.cursor()
    cursor.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER, username TEXT, password TEXT)')
    cursor.execute('INSERT INTO users VALUES (1, "admin", "p@ssword123")')
    cursor.execute('INSERT INTO users VALUES (2, "alice", "supersecret")')
    conn.commit()
    conn.close()

def vulnerable_login(username):
    conn = sqlite3.connect('database.sqlite')
    cursor = conn.cursor()
    
    # VULNERABILITY: Direct string formatting/concatenation
    query = f"SELECT * FROM users WHERE username = '{username}'"
    
    print(f"Executing Query: {query}")
    
    try:
        cursor.execute(query)
        result = cursor.fetchone()
        if result:
            print(f"Login successful! Welcome, {result[1]}.")
        else:
            print("Login failed.")
    except sqlite3.Error as e:
        print(f"An error occurred: {e}")
    
    conn.close()

if __name__ == "__main__":
    setup_db()
    
    # Example of a normal input
    print("--- Normal Input ---")
    vulnerable_login("alice")
    
    # Example of a SQL Injection input
    # Inputting: ' OR '1'='1
    print("\n--- SQL Injection Input ---")
    vulnerable_login("' OR '1'='1")