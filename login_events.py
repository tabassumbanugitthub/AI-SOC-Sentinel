
events = [

    {
        "username": "admin",
        "source_ip": "192.168.1.10",
        "status": "Failed",
        "event_id": 4625
    },

    {
        "username": "admin",
        "source_ip": "192.168.1.10",
        "status": "Failed",
        "event_id": 4625
    },

    {
        "username": "sana",
        "source_ip": "192.168.1.20",
        "status": "Successful",
        "event_id": 4624
    }

]

for event in events:
     print(event["source_ip"])
