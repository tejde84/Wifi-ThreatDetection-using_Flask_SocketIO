import random
import time

def detect_passive_attack():
    # Simulated passive attacks
    attacks = [
        None,
        ("Device_AA:BB:CC", "Eavesdropping"),
        ("Device_11:22:33", "Probe Request Sniffing"),
        ("Device_77:88:99", "Traffic Pattern Analysis")
    ]

    return random.choice(attacks)
