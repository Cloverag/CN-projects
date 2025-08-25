import hashlib
import time
import json
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

class Block:
    def __init__(self, index, timestamp, transactions, previous_hash, validator):
        self.index = index
        self.timestamp = timestamp
        self.transactions = transactions
        self.previous_hash = previous_hash
        self.validator = validator
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        # Using json.dumps on the transactions list with sort_keys ensures consistency
        block_string = str(self.index) + str(self.timestamp) + json.dumps(self.transactions, sort_keys=True) + str(self.previous_hash) + str(self.validator)
        return hashlib.sha256(block_string.encode()).hexdigest()

class Blockchain:
    def __init__(self, initial_authorities):
        self.pending_transactions = []
        self.chain = [self.create_genesis_block()]
        # Authorities are identified by their PEM-encoded public keys
        self.authorities = set(initial_authorities)

    def create_genesis_block(self):
        return Block(0, time.time(), [], "0", "genesis_validator")

    def get_latest_block(self):
        return self.chain[-1]

    def add_transaction(self, transaction, signature):
        """
        Verifies a transaction's signature and adds it to the pending list.
        """
        try:
            sender_public_key_pem = transaction['sender_public_key']
            public_key = serialization.load_pem_public_key(
                sender_public_key_pem.encode('utf-8')
            )

            # The signature was created over the JSON string of the transaction
            transaction_bytes = json.dumps(transaction, sort_keys=True).encode('utf-8')

            public_key.verify(
                signature,
                transaction_bytes,
                ec.ECDSA(hashes.SHA256())
            )

            # If verification passes, add it to the pending list
            self.pending_transactions.append(transaction)
            return True
        except (InvalidSignature, KeyError, ValueError) as e:
            print(f"Transaction verification failed: {e}")
            return False

    def add_authority(self, public_key_pem):
        self.authorities.add(public_key_pem)

    def create_new_block(self, validator_public_key_pem):
        """
        Creates a new block, requires the validator to be a known authority.
        """
        if validator_public_key_pem not in self.authorities:
            print(f"Error: Validator is not a recognized authority.")
            return None

        if not self.pending_transactions:
            print("No pending transactions to add to a new block.")
            return None

        prev_block = self.get_latest_block()
        new_block = Block(
            index=len(self.chain),
            timestamp=time.time(),
            transactions=self.pending_transactions,
            previous_hash=prev_block.hash,
            validator=validator_public_key_pem
        )

        self.pending_transactions = []
        self.chain.append(new_block)
        return new_block
