# Lazy7z-RS

A secure, feature-rich Rust utility for creating encrypted 7z archives with built-in integrity verification. Automatically generates strong passwords, calculates cryptographic hashes, and includes checksums within the archive for easy verification.

## Features

- 🔒 **Strong Encryption**: Uses 7z's AES-256 encryption with header encryption
- 🎯 **Automatic Password Generation**: Creates secure 18-character complex passwords
- 🔐 **BLAKE3 Hashing**: Uses modern BLAKE3 algorithm for file integrity verification
- 📁 **Directory Support**: Recursively processes files in directories
- 📊 **Internal Checksums**: Includes checksum files inside the archive
- ⏱️ **Timestamp Logging**: Human-readable timestamps for all operations
- ✅ **Archive Verification**: Automatically tests archive integrity after creation
- 🛡️ **Secure**: No temporary files left behind

## Installation

### Prerequisites

- Rust and Cargo (install from [rustup.rs](https://rustup.rs/))
- 7-Zip installed and available in PATH

### Build from Source

```bash
git clone <repository-url>
cd lazy7z_rs
cargo build --release