# Image Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue.svg)]()

High-performance command-line tool for scanning and cataloging image files from multiple sources.

## Features

- **Multi-Source Scanning**: Local directories, web servers (HTTP/HTTPS), Azure Blob Storage
- **High Performance**: Parallel processing with Rayon (local) and async I/O with Tokio (web)
- **Accurate Detection**: Magic bytes verification + file extension matching
- **Multiple Export Formats**: CSV, JSON, TXT, or all at once
- **Web Crawler**: Follows links, respects depth limits, handles authentication headers
- **Download Support**: Optional image downloading from web sources
- **Cross-Platform**: Works on Windows, Linux, and macOS

## Installation

### Pre-built Binaries

Download the latest release for your platform from the [Releases](../../releases) page:

| Platform | File |
|----------|------|
| Windows x64 | `image-scanner-v2.0.0-windows-x86_64.zip` |
| Linux x64 | `image-scanner-v2.0.0-linux-x86_64.tar.gz` |
| macOS | Build from source |

### Build from Source

```bash
# Clone the repository
git clone https://github.com/image-scanner/image-scanner.git
cd image-scanner

# Build release version
cargo build --release

# The binary will be in target/release/
```

**Cross-compile for Windows (from Linux):**
```bash
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

## Quick Start

```bash
# Scan a local directory
image-scanner local -p /path/to/photos -o results

# Crawl a website for images
image-scanner web -u https://example.com -o web_images

# Scan Azure Blob Storage
image-scanner azure -u "https://account.blob.core.windows.net/container?sas_token"
```

## Commands

### Local Directory Scanning

Scan local directories with parallel processing.

```bash
image-scanner local [OPTIONS] --path <PATH>
```

**Options:**

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--path` | `-p` | Directory to scan | Required |
| `--output` | `-o` | Output filename (no extension) | `images_report` |
| `--format` | `-f` | Format: csv, json, text, all | `csv` |
| `--mode` | `-m` | Detection: extension, magic, both | `both` |
| `--depth` | `-d` | Max directory depth | `100` |
| `--threads` | `-t` | Parallel threads | auto |
| `--quiet` | `-q` | Minimal output | false |
| `--include-hidden` | | Include hidden files | false |
| `--min-size` | | Min file size (bytes) | `100` |
| `--max-size` | | Max file size (0=unlimited) | `0` |

**Examples:**

```bash
# Basic scan with CSV output
image-scanner local -p ~/Pictures -o my_photos

# Export all formats with magic byte verification only
image-scanner local -p /data/images -f all -m magic

# Limit depth and use 4 threads
image-scanner local -p /media -d 5 -t 4 --include-hidden

# Filter by file size (1KB to 10MB)
image-scanner local -p /share --min-size 1024 --max-size 10485760
```

### Web Server Scanning

Crawl websites and extract image URLs.

```bash
image-scanner web [OPTIONS] --url <URL>
```

**Options:**

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--url` | `-u` | Base URL to crawl | Required |
| `--output` | `-o` | Output filename | `images_web_report` |
| `--format` | `-f` | Export format | `csv` |
| `--depth` | `-d` | Crawl depth (page levels) | `5` |
| `--concurrency` | `-c` | Concurrent requests | `10` |
| `--timeout` | | Request timeout (seconds) | `30` |
| `--quiet` | `-q` | Minimal output | false |
| `--download` | | Download found images | false |
| `--download-dir` | | Download directory | `downloaded_images` |
| `--follow-external` | | Follow external links | false |
| `--user-agent` | | Custom User-Agent | `ImageScanner/2.0` |
| `--header` | | Custom header (Key:Value) | - |
| `--filter` | | Regex URL filter | - |
| `--insecure` | | Accept invalid SSL certs | false |

**Examples:**

```bash
# Basic website crawl
image-scanner web -u https://example.com

# Deep crawl with download
image-scanner web -u https://photos.example.com -d 10 --download

# Filtered crawl with custom headers
image-scanner web -u https://api.example.com \
    --filter ".*\.(jpg|png|webp)$" \
    --header "Authorization:Bearer token123"

# High-concurrency crawl
image-scanner web -u https://cdn.example.com -c 50 --timeout 60
```

### Azure Blob Storage Scanning

Scan Azure Blob Storage containers.

```bash
image-scanner azure [OPTIONS] --url <URL>
```

**Options:**

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--url` | `-u` | Container URL with SAS token | Required |
| `--output` | `-o` | Output filename | `images_azure_report` |
| `--format` | `-f` | Export format | `csv` |
| `--prefix` | | Blob prefix/folder filter | - |
| `--concurrency` | `-c` | Concurrent requests | `20` |
| `--quiet` | `-q` | Minimal output | false |
| `--download` | | Download images | false |
| `--download-dir` | | Download directory | `azure_images` |

**Examples:**

```bash
# Scan entire container
image-scanner azure -u "https://myaccount.blob.core.windows.net/images?sv=2021..."

# Scan specific folder
image-scanner azure -u "https://myaccount.blob.core.windows.net/media?sv=2021..." \
    --prefix "photos/2024/"

# Download all images from container
image-scanner azure -u "https://myaccount.blob.core.windows.net/backup?sv=2021..." \
    --download --download-dir ./azure_backup
```

## Output Formats

### CSV

First column is the directory path, followed by filename and metadata.

```csv
Path,Filename,Extension,MIME Type,Size (bytes),Size (human),Full Path,Modified Date,Magic Verified,Source URL,Downloaded
/home/user/photos,image001.jpg,jpg,image/jpeg,2048576,2.00 MB,/home/user/photos/image001.jpg,2024-01-15 10:30:00,true,,
```

### JSON

Complete report with statistics and image array.

```json
{
  "statistics": {
    "scan_type": "local",
    "total_files_scanned": 1500,
    "images_found": 342,
    "total_size_bytes": 1073741824,
    "total_size_formatted": "1.00 GB",
    "scan_duration_seconds": 5.23,
    "files_per_second": 287.0,
    "formats_found": [
      {"format": "jpg", "count": 200},
      {"format": "png", "count": 142}
    ]
  },
  "images": [...]
}
```

### TXT

Simple list of full paths, one per line.

```
/home/user/photos/image001.jpg
/home/user/photos/image002.png
/home/user/photos/vacation/beach.webp
```

## Supported Formats

| Category | Extensions |
|----------|------------|
| Common | JPG, JPEG, PNG, GIF, BMP, WebP, TIFF, TIF, ICO, SVG |
| Modern | HEIC, HEIF, AVIF, JFIF |
| RAW | CR2, CR3, NEF, ARW, DNG, ORF, RW2, PEF, SRW, RAW |
| Professional | PSD, AI, EPS, EXR, HDR |
| Legacy | PCX, TGA, PBM, PGM, PPM, PNM |

## Performance

Benchmarks on typical hardware:

| Scenario | Performance |
|----------|-------------|
| Local SSD | 500-1000+ files/sec |
| Local HDD | 200-400 files/sec |
| Local NFS | 100-300 files/sec |
| Web crawl | Network limited |

- Handles 50,000+ files efficiently
- Minimal memory footprint (streaming processing)
- Parallel processing scales with CPU cores

## Network Path Support

**Windows UNC paths:**
```bash
image-scanner local -p "\\\\server\\share\\photos"
```

**Linux/macOS mounted shares:**
```bash
image-scanner local -p /mnt/nas/photos
```

## Building

### Requirements

- Rust 1.70 or newer
- For Windows cross-compilation: `mingw-w64`

### Development Build

```bash
cargo build
cargo test
cargo run -- local -p ./test_images
```

### Release Build

```bash
cargo build --release
```

### Cross-Compilation

```bash
# Windows from Linux
sudo apt install mingw-w64
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu

# Linux static binary
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-feature`)
3. Make your changes
4. Run tests (`cargo test`)
5. Commit (`git commit -m 'Add new feature'`)
6. Push (`git push origin feature/new-feature`)
7. Open a Pull Request

## License

MIT License - see [LICENSE](LICENSE) for details.

## Acknowledgments

Built with these excellent crates:

- [walkdir](https://crates.io/crates/walkdir) - Directory traversal
- [rayon](https://crates.io/crates/rayon) - Parallel processing
- [tokio](https://crates.io/crates/tokio) - Async runtime
- [reqwest](https://crates.io/crates/reqwest) - HTTP client
- [scraper](https://crates.io/crates/scraper) - HTML parsing
- [infer](https://crates.io/crates/infer) - File type detection
- [clap](https://crates.io/crates/clap) - CLI framework
- [serde](https://crates.io/crates/serde) - Serialization
