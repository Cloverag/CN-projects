import time
import json
import matplotlib.pyplot as plt
import numpy as np

from .network import Device, Network
from .pki_simulation import CertificateAuthority

def run_pki_simulation(device_count):
    """Simulates the PKI model and returns performance metrics."""
    print(f"\n--- Running PKI Simulation with {device_count} devices ---")

    # Setup
    ca = CertificateAuthority()
    devices = [Device() for _ in range(device_count)]
    for device in devices:
        ca.register_device(device)

    # --- Latency Measurement ---
    total_latency = 0
    for device in devices:
        auth_transaction, signature = device.create_authentication_transaction()

        start_time = time.perf_counter()
        ca.authenticate_device(auth_transaction, signature)
        end_time = time.perf_counter()

        total_latency += (end_time - start_time)

    avg_latency = total_latency / device_count if device_count > 0 else 0

    # --- Overhead Measurement (simplified) ---
    # Size of one transaction sent to the central server
    sample_transaction, signature = devices[0].create_authentication_transaction()
    overhead = len(json.dumps(sample_transaction).encode('utf-8')) + len(signature)

    print(f"PKI Results: Avg Latency={avg_latency:.6f}s, Overhead per auth={overhead} bytes")
    return avg_latency, overhead

def run_blockchain_simulation(device_count):
    """Simulates the Blockchain model and returns performance metrics."""
    print(f"\n--- Running Blockchain Simulation with {device_count} devices ---")

    # Setup
    authority_node = Device()
    network = Network(authority_devices=[authority_node])
    devices = [Device() for _ in range(device_count)]
    for device in devices:
        network.add_device(device)

    # --- Latency Measurement ---
    # Here, latency includes transaction verification AND block creation
    total_latency = 0
    for device in devices:
        auth_transaction, signature = device.create_authentication_transaction()

        start_time = time.perf_counter()

        # 1. Transaction is verified and added to pending pool
        network.blockchain.add_transaction(auth_transaction, signature)

        # 2. Authority creates a block (we'll do one block per transaction for this test)
        network.blockchain.create_new_block(authority_node.get_public_key_pem())

        end_time = time.perf_counter()
        total_latency += (end_time - start_time)

    avg_latency = total_latency / device_count if device_count > 0 else 0

    # --- Overhead Measurement (simplified) ---
    # Overhead is more complex. It's the transaction broadcast + the block broadcast.
    # For this simulation, we'll calculate it as:
    # (size of transaction * num_devices) + (size of block * num_devices)
    # This is a rough estimate of total network traffic for all authentications.
    sample_transaction, signature = devices[0].create_authentication_transaction()
    transaction_size = len(json.dumps(sample_transaction).encode('utf-8')) + len(signature)

    # Create a sample block to measure its size
    sample_block = network.blockchain.get_latest_block()
    block_size = len(json.dumps(sample_block.transactions).encode('utf-8')) # Simplified

    overhead = transaction_size + block_size # Overhead for one auth event

    print(f"Blockchain Results: Avg Latency={avg_latency:.6f}s, Overhead per auth={overhead} bytes")
    return avg_latency, overhead

def plot_results(device_counts, pki_latencies, bc_latencies, pki_overheads, bc_overheads):
    """Generates and saves plots for the simulation results."""

    # Latency Plot
    plt.figure(figsize=(10, 5))
    plt.plot(device_counts, pki_latencies, 'o-', label='PKI Latency')
    plt.plot(device_counts, bc_latencies, 's-', label='Blockchain Latency')
    plt.title('Authentication Latency vs. Number of Devices')
    plt.xlabel('Number of Devices')
    plt.ylabel('Average Latency (seconds)')
    plt.grid(True)
    plt.legend()
    plt.savefig('latency_comparison.png')
    print("\nLatency comparison plot saved to latency_comparison.png")

    # Overhead Plot
    plt.figure(figsize=(10, 5))
    plt.plot(device_counts, pki_overheads, 'o-', label='PKI Overhead')
    plt.plot(device_counts, bc_overheads, 's-', label='Blockchain Overhead')
    plt.title('Communication Overhead vs. Number of Devices')
    plt.xlabel('Number of Devices')
    plt.ylabel('Overhead per Authentication (bytes)')
    plt.grid(True)
    plt.legend()
    plt.savefig('overhead_comparison.png')
    print("Overhead comparison plot saved to overhead_comparison.png")

if __name__ == '__main__':
    device_counts = [1, 5, 10] # Using smaller numbers for quick simulation

    pki_results = {'latencies': [], 'overheads': []}
    bc_results = {'latencies': [], 'overheads': []}

    for count in device_counts:
        pki_lat, pki_ovh = run_pki_simulation(count)
        pki_results['latencies'].append(pki_lat)
        pki_results['overheads'].append(pki_ovh)

        bc_lat, bc_ovh = run_blockchain_simulation(count)
        bc_results['latencies'].append(bc_lat)
        bc_results['overheads'].append(bc_ovh)

    plot_results(device_counts, pki_results['latencies'], bc_results['latencies'], pki_results['overheads'], bc_results['overheads'])
