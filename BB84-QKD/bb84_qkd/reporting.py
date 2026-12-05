import json

def report(session):
    print(json.dumps(session.public_stats(),indent=2))
