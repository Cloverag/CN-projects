# Blockchain-Enabled Secure 6G Communication Simulation

This project simulates and compares two authentication models for a secure 6G network environment:
1.  A traditional, centralized **Public Key Infrastructure (PKI)** model.
2.  A decentralized **Blockchain-based** model using a Proof of Authority (PoA) consensus mechanism.

The goal is to evaluate and compare these two models based on performance metrics like authentication latency and communication overhead.

## Project Structure

- `src/blockchain.py`: Contains the core implementation of the `Block` and `Blockchain` classes, including the PoA consensus logic.
- `src/network.py`: Implements the `Device` class (with cryptographic key pairs) and the `Network` class that manages the blockchain simulation.
- `src/pki_simulation.py`: Implements the comparative `CertificateAuthority` class for the centralized PKI model.
- `src/evaluation.py`: The main script to run the simulations, collect performance metrics, and generate comparison plots.
- `latency_comparison.png`: Output plot comparing the authentication latency of PKI vs. Blockchain.
- `overhead_comparison.png`: Output plot comparing the communication overhead of PKI vs. Blockchain.

## Setup

To run the simulation, you need Python and the following libraries.

```bash
pip install cryptography matplotlib
```

## How to Run

To run the full evaluation and generate the comparison plots, execute the `evaluation.py` script as a module from the root directory of the project:

```bash
python -m src.evaluation
```

The script will print the results to the console and save the plots (`latency_comparison.png` and `overhead_comparison.png`) in the root directory.
