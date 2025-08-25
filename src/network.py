from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

import time
import json

# Import the blockchain components from the other file
from src.blockchain import Blockchain, Block

class Device:
    def __init__(self):
        self._private_key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = self._private_key.public_key()

    def get_public_key_pem(self):
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

    def create_authentication_transaction(self):
        transaction = {
            'sender_public_key': self.get_public_key_pem(),
            'data': 'Authentication Request',
            'timestamp': time.time()
        }
        transaction_bytes = json.dumps(transaction, sort_keys=True).encode('utf-8')
        signature = self._private_key.sign(
            transaction_bytes,
            ec.ECDSA(hashes.SHA256())
        )
        return transaction, signature

class Network:
    def __init__(self, authority_devices):
        self.devices = []
        authority_public_keys = [d.get_public_key_pem() for d in authority_devices]
        self.blockchain = Blockchain(initial_authorities=authority_public_keys)
        self.authorities = authority_devices
        for device in authority_devices:
            self.add_device(device)

    def add_device(self, device):
        self.devices.append(device)

    def get_an_authority(self):
        if self.authorities:
            return self.authorities[0]
        return None

def print_blockchain(blockchain):
    print("\n--- Blockchain Status ---")
    for block in blockchain.chain:
        print(f"Index: {block.index}")
        print(f"Timestamp: {block.timestamp}")
        print(f"Transactions: {json.dumps(block.transactions, indent=2)}")
        print(f"Validator: {block.validator[:30]}...") # Print first 30 chars
        print(f"Hash: {block.hash}")
        print("-" * 25)

# --- Simulation ---
if __name__ == '__main__':
    # 1. Setup Network and Authority
    authority_node = Device()
    network = Network(authority_devices=[authority_node])
    print("Network initialized with one authority node.")

    # 2. A new device joins and wants to authenticate
    device1 = Device()
    network.add_device(device1)
    print(f"\nDevice 1 joined the network.")

    # 3. Device creates and signs an authentication transaction
    auth_transaction, signature = device1.create_authentication_transaction()
    print("Device 1 created a signed authentication transaction.")

    # 4. Transaction is submitted to the blockchain and verified
    print("Submitting transaction to the blockchain for verification...")
    is_added = network.blockchain.add_transaction(auth_transaction, signature)

    if is_added:
        print("Transaction verified and added to the pending pool.")
        print(f"Pending transactions: {len(network.blockchain.pending_transactions)}")
    else:
        print("Transaction failed verification.")

    # 5. An authority node creates a new block
    print("\nAn authority node is creating a new block...")
    authority = network.get_an_authority()
    if authority:
        new_block = network.blockchain.create_new_block(authority.get_public_key_pem())
        if new_block:
            print("New block created successfully.")

    # 6. Print the final state of the blockchain
    print_blockchain(network.blockchain)

    # 7. Simulate a bad transaction (e.g., bad signature)
    print("\n--- Simulating Attack: Transaction with Bad Signature ---")
    device2 = Device()
    bad_signer = Device() # A different device signs it

    bad_transaction, _ = device2.create_authentication_transaction()
    # Sign with the wrong key
    _, bad_signature = bad_signer.create_authentication_transaction()

    print("Submitting transaction with a mismatched signature...")
    is_added_bad = network.blockchain.add_transaction(bad_transaction, bad_signature)
    if not is_added_bad:
        print("Blockchain correctly rejected the transaction with a bad signature.")
    else:
        print("ERROR: Blockchain accepted a fraudulent transaction!")
