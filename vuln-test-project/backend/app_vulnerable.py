# Deliberately vulnerable code for testing the scanner. Do not deploy.
import os, hashlib, pickle, random, requests

API_KEY = "demo-key-123456"

def run(db, blob):
    name = input()
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    db.execute(query)
    os.system("ping " + name)
    open("files/" + name).read()
    requests.get(name)
    eval(name)
    age = int(name)
    pickle.loads(blob)
    hashlib.md5(b"password")
    token = random.randint(1000, 9999)
    requests.get("https://example.com", verify=False)
