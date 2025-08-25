import time
import json
from .network import Device  # Relative import for running as a module
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

class CertificateAuthority:
    def __init__(self):
        # The CA maintains a registry of trusted public keys
        self.registry = set()
        print("Certificate Authority (CA) created.")

    def register_device(self, device):
        """Adds a device's public key to the trusted registry."""
        public_key_pem = device.get_public_key_pem()
        self.registry.add(public_key_pem)
        print(f"Device with public key starting with '{public_key_pem[:20]}...' registered with CA.")

    def authenticate_device(self, transaction, signature):
        """Authenticates a device by verifying its signature against the registry."""
        try:
            public_key_pem = transaction['sender_public_key']

            # 1. Check if the device is registered
            if public_key_pem not in self.registry:
                print("Authentication failed: Device not registered with CA.")
                return False

            # 2. Verify the signature (same logic as blockchain)
            public_key = serialization.load_pem_public_key(public_key_pem.encode('utf-8'))
            transaction_bytes = json.dumps(transaction, sort_keys=True).encode('utf-8')

            public_key.verify(signature, transaction_bytes, ec.ECDSA(hashes.SHA256()))

            print("Authentication successful: Signature verified by CA.")
            return True
        except InvalidSignature:
            print(f"Authentication failed: Invalid signature.")
            return False
        except Exception as e:
            print(f"Authentication failed due to an unexpected error: {e}")
            return False

# --- PKI Simulation ---
if __name__ == '__main__':
    # 1. Setup CA and Devices
    ca = CertificateAuthority()
    device1 = Device()
    device2 = Device()
    unregistered_device = Device()

    # 2. Register legitimate devices with the CA
    print("\n--- Device Registration ---")
    ca.register_device(device1)
    ca.register_device(device2)

    # 3. Simulate a valid authentication request
    print("\n--- Simulating Valid Authentication ---")
    auth_transaction, signature = device1.create_authentication_transaction()
    ca.authenticate_device(auth_transaction, signature)

    # 4. Simulate a request from an unregistered device
    print("\n--- Simulating Attack: Unregistered Device ---")
    unreg_trans, unreg_sig = unregistered_device.create_authentication_transaction()
    ca.authenticate_device(unreg_trans, unreg_sig)

    # 5. Simulate a request with a bad signature
    print("\n--- Simulating Attack: Bad Signature ---")
    # Device 1's transaction, but signed by Device 2
    trans_from_1, _ = device1.create_authentication_transaction()
    _, sig_from_2 = device2.create_authentication_transaction()
    ca.authenticate_device(trans_from_1, sig_from_2)
