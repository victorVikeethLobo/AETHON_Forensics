# backend/evidence_simulator.py

from datetime import datetime, timedelta

def generate_simulated_logs():
    """
    Generates representative simulated forensic logs
    to demonstrate reconnaissance behavior.
    """

    start_time = datetime.now()

    web_logs = [
        {
            "timestamp": start_time + timedelta(seconds=1),
            "source_ip": "192.168.1.10",
            "method": "GET",
            "endpoint": "/admin",
            "status": 404
        },
        {
            "timestamp": start_time + timedelta(seconds=2),
            "source_ip": "192.168.1.10",
            "method": "GET",
            "endpoint": "/wp-login.php",
            "status": 404
        },
        {
            "timestamp": start_time + timedelta(seconds=3),
            "source_ip": "192.168.1.10",
            "method": "GET",
            "endpoint": "/hidden",
            "status": 403
        },
        {
            "timestamp": start_time + timedelta(seconds=4),
            "source_ip": "192.168.1.10",
            "method": "GET",
            "endpoint": "/login",
            "status": 404
        }
    ]

    ssh_logs = [
        {
            "timestamp": start_time + timedelta(seconds=5),
            "source_ip": "192.168.1.10",
            "username": "admin",
            "result": "FAILED"
        },
        {
            "timestamp": start_time + timedelta(seconds=6),
            "source_ip": "192.168.1.10",
            "username": "root",
            "result": "FAILED"
        }
    ]

    return {
        "web_logs": web_logs,
        "ssh_logs": ssh_logs,
        "metadata": {
            "scenario": "Simulated Web Enumeration + SSH Authentication Probing",
            "generated_at": start_time.isoformat()
        }
    }
