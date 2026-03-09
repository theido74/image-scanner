//! # Image Scanner v2.0.0
//!
//! High-performance image file scanner supporting multiple sources:
//! - Local directories (Windows/Linux/macOS)
//! - Web servers (HTTP/HTTPS crawling)
//! - Azure Blob Storage containers
//! - Apache/Nginx file indexes
//!
//! ## Features
//! - Parallel processing with configurable thread count
//! - Magic bytes verification for accurate image detection
//! - Multiple export formats (CSV, JSON, TXT)
//! - Download capability for remote images
//!
//! ## License
//! MIT License - Open Source Software

use anyhow::{Context, Result};
use chrono::{DateTime, Local};
use clap::{Parser, Subcommand, ValueEnum};
use csv::Writer as CsvWriter;
use futures::stream::{self, StreamExt};
use indicatif::{ParallelProgressIterator, ProgressBar, ProgressStyle};
use rayon::prelude::*;
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, USER_AGENT};
use reqwest::Client;
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;
use url::Url;
use walkdir::WalkDir;

/// Extensions d'images connues (en minuscules)
const IMAGE_EXTENSIONS: &[&str] = &[
    // Formats courants
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "tiff", "tif",
    // Formats RAW
    "raw", "cr2", "cr3", "nef", "arw", "dng", "orf", "rw2", "pef", "srw",
    // Autres
    "ico", "svg", "heic", "heif", "avif", "jfif", "psd", "ai", "eps",
    "pcx", "tga", "exr", "hdr", "pbm", "pgm", "ppm", "pnm",
];

/// Signatures magiques pour les formats d'images
const MAGIC_SIGNATURES: &[(&[u8], &str)] = &[
    (&[0xFF, 0xD8, 0xFF], "jpeg"),
    (&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"BM", "bmp"),
    (b"RIFF", "webp"),
    (&[0x49, 0x49, 0x2A, 0x00], "tiff"),
    (&[0x4D, 0x4D, 0x00, 0x2A], "tiff"),
    (&[0x00, 0x00, 0x01, 0x00], "ico"),
    (b"8BPS", "psd"),
];

/// Custom error types for the scanner
#[derive(Error, Debug)]
pub enum ScannerError {
    #[error("Path not found: {0}")]
    PathNotFound(String),
    #[error("Path is not a directory: {0}")]
    NotADirectory(String),
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    #[error("Network error: {0}")]
    NetworkError(String),
    #[error("Access denied: {0}")]
    AccessError(String),
}

/// Output format options
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OutputFormat {
    Csv,
    Json,
    Text,
    All,
}

/// Verification mode for image detection
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum VerificationMode {
    Extension,
    Magic,
    Both,
}

/// Main CLI arguments
#[derive(Parser, Debug)]
#[command(
    name = "image-scanner",
    author = "Open Source Contributors",
    version = "2.0.0",
    about = "High-performance image scanner for local & remote sources",
    long_about = "Optimized scanner to collect images from:\n\
                  - Local directories (Windows/Linux/macOS)\n\
                  - Web servers (HTTP/HTTPS)\n\
                  - Azure Blob Storage\n\
                  - Apache/Nginx file indexes"
)]
pub struct Args {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Scan a local directory
    #[command(name = "local", about = "Scan a local directory for images")]
    Local(LocalArgs),

    /// Scan a web server via HTTP/HTTPS
    #[command(name = "web", about = "Crawl a web server for images")]
    Web(WebArgs),

    /// Scan Azure Blob Storage
    #[command(name = "azure", about = "Scan Azure Blob Storage container")]
    Azure(AzureArgs),
}

/// Arguments for local directory scanning
#[derive(Parser, Debug, Clone)]
pub struct LocalArgs {
    /// Path to the directory to scan
    #[arg(short = 'p', long)]
    pub path: PathBuf,

    /// Output file name (without extension)
    #[arg(short = 'o', long, default_value = "images_report")]
    pub output: String,

    /// Export format
    #[arg(short = 'f', long, value_enum, default_value = "csv")]
    pub format: OutputFormat,

    /// Verification mode for image detection
    #[arg(short = 'm', long, value_enum, default_value = "both")]
    pub mode: VerificationMode,

    /// Maximum directory depth (0 = unlimited)
    #[arg(short = 'd', long, default_value = "100")]
    pub depth: usize,

    /// Number of parallel threads
    #[arg(short = 't', long)]
    pub threads: Option<usize>,

    /// Quiet mode (minimal output)
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Include hidden files (starting with .)
    #[arg(long)]
    pub include_hidden: bool,

    /// Minimum file size in bytes
    #[arg(long, default_value = "100")]
    pub min_size: u64,

    /// Maximum file size (0 = unlimited)
    #[arg(long, default_value = "0")]
    pub max_size: u64,
}

/// Arguments for web server scanning
#[derive(Parser, Debug, Clone)]
pub struct WebArgs {
    /// Base URL to crawl
    #[arg(short = 'u', long)]
    pub url: String,

    /// Output file name
    #[arg(short = 'o', long, default_value = "images_web_report")]
    pub output: String,

    /// Export format
    #[arg(short = 'f', long, value_enum, default_value = "csv")]
    pub format: OutputFormat,

    /// Crawl depth (number of page levels)
    #[arg(short = 'd', long, default_value = "5")]
    pub depth: usize,

    /// Number of concurrent requests
    #[arg(short = 'c', long, default_value = "10")]
    pub concurrency: usize,

    /// Request timeout in seconds
    #[arg(long, default_value = "30")]
    pub timeout: u64,

    /// Quiet mode
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Download found images
    #[arg(long)]
    pub download: bool,

    /// Download directory
    #[arg(long, default_value = "downloaded_images")]
    pub download_dir: String,

    /// Follow external links
    #[arg(long)]
    pub follow_external: bool,

    /// Custom User-Agent
    #[arg(long, default_value = "ImageScanner/2.0")]
    pub user_agent: String,

    /// Custom headers (format: "Key:Value")
    #[arg(long)]
    pub header: Vec<String>,

    /// Regex pattern to filter URLs
    #[arg(long)]
    pub filter: Option<String>,

    /// Accept invalid SSL certificates
    #[arg(long)]
    pub insecure: bool,
}

/// Arguments for Azure Blob Storage scanning
#[derive(Parser, Debug, Clone)]
pub struct AzureArgs {
    /// Container URL (with SAS token if required)
    #[arg(short = 'u', long)]
    pub url: String,

    /// Output file name
    #[arg(short = 'o', long, default_value = "images_azure_report")]
    pub output: String,

    /// Export format
    #[arg(short = 'f', long, value_enum, default_value = "csv")]
    pub format: OutputFormat,

    /// Prefix/folder to scan
    #[arg(long)]
    pub prefix: Option<String>,

    /// Number of concurrent requests
    #[arg(short = 'c', long, default_value = "20")]
    pub concurrency: usize,

    /// Quiet mode
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Download images
    #[arg(long)]
    pub download: bool,

    /// Download directory
    #[arg(long, default_value = "azure_images")]
    pub download_dir: String,
}

/// Image information structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageInfo {
    pub full_path: String,
    pub filename: String,
    pub extension: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub size_formatted: String,
    pub parent_folder: String,
    pub modified_date: String,
    pub magic_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downloaded: Option<bool>,
}

/// Scan statistics structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanStatistics {
    pub scan_type: String,
    pub total_files_scanned: usize,
    pub total_folders_scanned: usize,
    pub images_found: usize,
    pub total_size_bytes: u64,
    pub total_size_formatted: String,
    pub scan_duration_seconds: f64,
    pub files_per_second: f64,
    pub scan_date: String,
    pub source_path: String,
    pub formats_found: Vec<FormatCount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pages_crawled: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub images_downloaded: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormatCount {
    pub format: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub statistics: ScanStatistics,
    pub images: Vec<ImageInfo>,
}

// ============================================================================
// SCANNER LOCAL
// ============================================================================

pub struct LocalScanner {
    args: LocalArgs,
    image_extensions: HashSet<String>,
}

impl LocalScanner {
    pub fn new(args: LocalArgs) -> Result<Self> {
        if !args.path.exists() {
            return Err(ScannerError::PathNotFound(args.path.display().to_string()).into());
        }
        if !args.path.is_dir() {
            return Err(ScannerError::NotADirectory(args.path.display().to_string()).into());
        }

        if let Some(threads) = args.threads {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build_global()
                .ok();
        }

        let image_extensions: HashSet<String> = IMAGE_EXTENSIONS
            .iter()
            .map(|s| s.to_lowercase())
            .collect();

        Ok(Self { args, image_extensions })
    }

    pub fn run(&self) -> Result<ScanReport> {
        let start_time = Instant::now();

        println!("[*] LOCAL scan started...");
        println!("    Directory: {}", self.args.path.display());
        println!();

        let all_files = self.collect_files()?;
        let total_files = all_files.len();
        println!("    [+] {} files found", total_files);

        let images = self.analyze_files(all_files)?;
        println!("    [+] {} images detected", images.len());

        let duration = start_time.elapsed();
        let statistics = self.generate_statistics(&images, total_files, duration);

        let report = ScanReport { statistics, images };
        self.export_report(&report)?;

        Ok(report)
    }

    fn collect_files(&self) -> Result<Vec<PathBuf>> {
        let mut walker = WalkDir::new(&self.args.path);
        if self.args.depth > 0 {
            walker = walker.max_depth(self.args.depth);
        }

        let files: Vec<PathBuf> = walker
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| {
                if !self.args.include_hidden {
                    let name = e.file_name().to_string_lossy();
                    if name.starts_with('.') {
                        return false;
                    }
                }
                e.file_type().is_file()
            })
            .map(|e| e.path().to_path_buf())
            .collect();

        Ok(files)
    }

    fn analyze_files(&self, files: Vec<PathBuf>) -> Result<Vec<ImageInfo>> {
        let progress = if self.args.quiet {
            ProgressBar::hidden()
        } else {
            let pb = ProgressBar::new(files.len() as u64);
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({percent}%)")
                    .unwrap()
                    .progress_chars("█▓▒░"),
            );
            pb
        };

        let images: Vec<ImageInfo> = files
            .par_iter()
            .progress_with(progress.clone())
            .filter_map(|path| self.analyze_file(path).ok().flatten())
            .collect();

        progress.finish_with_message("Analysis complete");
        Ok(images)
    }

    fn analyze_file(&self, path: &Path) -> Result<Option<ImageInfo>> {
        let metadata = fs::metadata(path)?;
        let size = metadata.len();

        if size < self.args.min_size {
            return Ok(None);
        }
        if self.args.max_size > 0 && size > self.args.max_size {
            return Ok(None);
        }

        let extension = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        let (is_image, mime_type, magic_verified) = match self.args.mode {
            VerificationMode::Extension => {
                let is_img = self.image_extensions.contains(&extension);
                (is_img, format!("image/{}", &extension), false)
            }
            VerificationMode::Magic => {
                let result = self.check_magic_bytes(path)?;
                (result.0, result.1, result.0)
            }
            VerificationMode::Both => {
                let ext_match = self.image_extensions.contains(&extension);
                if ext_match {
                    let magic_result = self.check_magic_bytes(path)?;
                    (true, magic_result.1.clone(), magic_result.0)
                } else {
                    let magic_result = self.check_magic_bytes(path)?;
                    (magic_result.0, magic_result.1, magic_result.0)
                }
            }
        };

        if !is_image {
            return Ok(None);
        }

        let filename = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let parent_folder = path.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
        let modified_date = metadata
            .modified()
            .map(|t| {
                let datetime: DateTime<Local> = t.into();
                datetime.format("%Y-%m-%d %H:%M:%S").to_string()
            })
            .unwrap_or_else(|_| "Inconnu".to_string());

        Ok(Some(ImageInfo {
            full_path: path.to_string_lossy().to_string(),
            filename,
            extension,
            mime_type,
            size_bytes: size,
            size_formatted: format_size(size),
            parent_folder,
            modified_date,
            magic_verified,
            source_url: None,
            downloaded: None,
        }))
    }

    fn check_magic_bytes(&self, path: &Path) -> Result<(bool, String)> {
        if let Some(kind) = infer::get_from_path(path)? {
            if kind.mime_type().starts_with("image/") {
                return Ok((true, kind.mime_type().to_string()));
            }
        }

        let mut file = File::open(path)?;
        let mut buffer = [0u8; 32];
        let bytes_read = file.read(&mut buffer)?;

        for (signature, format) in MAGIC_SIGNATURES {
            if bytes_read >= signature.len() && buffer.starts_with(signature) {
                return Ok((true, format!("image/{}", format)));
            }
        }

        Ok((false, String::new()))
    }

    fn generate_statistics(&self, images: &[ImageInfo], total_files: usize, duration: Duration) -> ScanStatistics {
        let total_size: u64 = images.iter().map(|i| i.size_bytes).sum();
        let duration_secs = duration.as_secs_f64();

        let mut format_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for img in images {
            *format_counts.entry(img.extension.clone()).or_insert(0) += 1;
        }

        let mut formats_found: Vec<FormatCount> = format_counts
            .into_iter()
            .map(|(format, count)| FormatCount { format, count })
            .collect();
        formats_found.sort_by(|a, b| b.count.cmp(&a.count));

        let unique_folders: HashSet<_> = images.iter().map(|i| &i.parent_folder).collect();

        ScanStatistics {
            scan_type: "local".to_string(),
            total_files_scanned: total_files,
            total_folders_scanned: unique_folders.len(),
            images_found: images.len(),
            total_size_bytes: total_size,
            total_size_formatted: format_size(total_size),
            scan_duration_seconds: duration_secs,
            files_per_second: total_files as f64 / duration_secs.max(0.001),
            scan_date: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            source_path: self.args.path.display().to_string(),
            formats_found,
            pages_crawled: None,
            images_downloaded: None,
        }
    }

    fn export_report(&self, report: &ScanReport) -> Result<()> {
        export_report(&self.args.output, &self.args.format, report)
    }
}

// ============================================================================
// SCANNER WEB
// ============================================================================

pub struct WebScanner {
    args: WebArgs,
    client: Client,
    image_extensions: HashSet<String>,
    visited_urls: tokio::sync::Mutex<HashSet<String>>,
    filter_regex: Option<Regex>,
}

impl WebScanner {
    pub fn new(args: WebArgs) -> Result<Self> {
        // Valider l'URL
        Url::parse(&args.url).map_err(|_| ScannerError::InvalidUrl(args.url.clone()))?;

        // Construire les headers
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_str(&args.user_agent).unwrap());
        headers.insert(ACCEPT, HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9,image/*;q=0.8,*/*;q=0.7"));

        for h in &args.header {
            if let Some((key, value)) = h.split_once(':') {
                if let (Ok(k), Ok(v)) = (
                    reqwest::header::HeaderName::try_from(key.trim()),
                    HeaderValue::from_str(value.trim()),
                ) {
                    headers.insert(k, v);
                }
            }
        }

        // Construire le client HTTP
        let client = Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(args.timeout))
            .danger_accept_invalid_certs(args.insecure)
            .pool_max_idle_per_host(args.concurrency)
            .build()?;

        let image_extensions: HashSet<String> = IMAGE_EXTENSIONS.iter().map(|s| s.to_lowercase()).collect();

        let filter_regex = args.filter.as_ref().and_then(|f| Regex::new(f).ok());

        Ok(Self {
            args,
            client,
            image_extensions,
            visited_urls: tokio::sync::Mutex::new(HashSet::new()),
            filter_regex,
        })
    }

    pub async fn run(&self) -> Result<ScanReport> {
        let start_time = Instant::now();

        println!("[*] WEB scan started...");
        println!("    URL: {}", self.args.url);
        println!("    Depth: {}", self.args.depth);
        println!("    Concurrency: {}", self.args.concurrency);
        if self.args.download {
            println!("    Download enabled: {}", self.args.download_dir);
        }
        println!();

        // Crawl pages and collect image URLs
        let (image_urls, pages_crawled) = self.crawl_pages().await?;
        println!("    [+] {} image URLs found on {} pages", image_urls.len(), pages_crawled);

        // Analyze/download images
        let images = self.analyze_images(image_urls).await?;
        println!("    [+] {} images validated", images.len());

        let downloaded_count = if self.args.download {
            images.iter().filter(|i| i.downloaded == Some(true)).count()
        } else {
            0
        };

        let duration = start_time.elapsed();
        let statistics = self.generate_statistics(&images, pages_crawled, downloaded_count, duration);

        let report = ScanReport { statistics, images };
        export_report(&self.args.output, &self.args.format, &report)?;

        Ok(report)
    }

    async fn crawl_pages(&self) -> Result<(Vec<String>, usize)> {
        let base_url = Url::parse(&self.args.url)?;
        let base_domain = base_url.host_str().unwrap_or("").to_string();

        let mut to_visit: VecDeque<(String, usize)> = VecDeque::new();
        to_visit.push_back((self.args.url.clone(), 0));

        let mut image_urls: HashSet<String> = HashSet::new();
        let mut pages_crawled = 0;

        let progress = if self.args.quiet {
            ProgressBar::hidden()
        } else {
            let pb = ProgressBar::new_spinner();
            pb.set_style(
                ProgressStyle::default_spinner()
                    .template("{spinner:.green} [{elapsed}] Pages: {pos} | Images trouvées: {msg}")
                    .unwrap(),
            );
            pb
        };

        while let Some((url, depth)) = to_visit.pop_front() {
            if depth > self.args.depth {
                continue;
            }

            {
                let mut visited = self.visited_urls.lock().await;
                if visited.contains(&url) {
                    continue;
                }
                visited.insert(url.clone());
            }

            progress.set_position(pages_crawled as u64);
            progress.set_message(format!("{}", image_urls.len()));

            match self.fetch_page(&url).await {
                Ok((found_images, found_links)) => {
                    pages_crawled += 1;

                    for img_url in found_images {
                        if self.is_valid_image_url(&img_url) {
                            if let Some(ref regex) = self.filter_regex {
                                if !regex.is_match(&img_url) {
                                    continue;
                                }
                            }
                            image_urls.insert(img_url);
                        }
                    }

                    if depth < self.args.depth {
                        for link in found_links {
                            if let Ok(link_url) = Url::parse(&link) {
                                let link_domain = link_url.host_str().unwrap_or("");
                                if link_domain == base_domain || self.args.follow_external {
                                    let visited = self.visited_urls.lock().await;
                                    if !visited.contains(&link) {
                                        to_visit.push_back((link, depth + 1));
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    if !self.args.quiet {
                        eprintln!("    [!] Error on {}: {}", url, e);
                    }
                }
            }
        }

        progress.finish_and_clear();
        Ok((image_urls.into_iter().collect(), pages_crawled))
    }

    async fn fetch_page(&self, url: &str) -> Result<(Vec<String>, Vec<String>)> {
        let response = self.client.get(url).send().await?;
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let base_url = Url::parse(url)?;
        let mut images = Vec::new();
        let mut links = Vec::new();

        // Si c'est une image directe
        if content_type.starts_with("image/") {
            images.push(url.to_string());
            return Ok((images, links));
        }

        // Parser le HTML
        if content_type.contains("text/html") || content_type.is_empty() {
            let html = response.text().await?;
            let document = Html::parse_document(&html);

            // Chercher les images <img src="...">
            let img_selector = Selector::parse("img[src]").unwrap();
            for element in document.select(&img_selector) {
                if let Some(src) = element.value().attr("src") {
                    if let Ok(abs_url) = base_url.join(src) {
                        images.push(abs_url.to_string());
                    }
                }
                // srcset pour les images responsives
                if let Some(srcset) = element.value().attr("srcset") {
                    for part in srcset.split(',') {
                        if let Some(src) = part.trim().split_whitespace().next() {
                            if let Ok(abs_url) = base_url.join(src) {
                                images.push(abs_url.to_string());
                            }
                        }
                    }
                }
            }

            // Chercher les liens <a href="...">
            let a_selector = Selector::parse("a[href]").unwrap();
            for element in document.select(&a_selector) {
                if let Some(href) = element.value().attr("href") {
                    if let Ok(abs_url) = base_url.join(href) {
                        let url_str = abs_url.to_string();
                        
                        // Si c'est un lien vers une image
                        if self.is_image_extension(&url_str) {
                            images.push(url_str);
                        } else if !href.starts_with('#') && !href.starts_with("javascript:") {
                            links.push(url_str);
                        }
                    }
                }
            }

            // Chercher les background images dans le style
            let style_regex = Regex::new(r#"url\(['"]?([^'")\s]+)['"]?\)"#).unwrap();
            for cap in style_regex.captures_iter(&html) {
                if let Some(url_match) = cap.get(1) {
                    if let Ok(abs_url) = base_url.join(url_match.as_str()) {
                        let url_str = abs_url.to_string();
                        if self.is_image_extension(&url_str) {
                            images.push(url_str);
                        }
                    }
                }
            }

            // Support des index Apache/Nginx
            let pre_selector = Selector::parse("pre a[href], td a[href]").unwrap();
            for element in document.select(&pre_selector) {
                if let Some(href) = element.value().attr("href") {
                    if self.is_image_extension(href) {
                        if let Ok(abs_url) = base_url.join(href) {
                            images.push(abs_url.to_string());
                        }
                    }
                }
            }
        }

        Ok((images, links))
    }

    fn is_image_extension(&self, url: &str) -> bool {
        let url_lower = url.to_lowercase();
        // Enlever les query params pour vérifier l'extension
        let path = url_lower.split('?').next().unwrap_or(&url_lower);
        self.image_extensions.iter().any(|ext| path.ends_with(&format!(".{}", ext)))
    }

    fn is_valid_image_url(&self, url: &str) -> bool {
        // Vérifier que c'est une URL valide
        if Url::parse(url).is_err() {
            return false;
        }

        // Exclure les data URIs trop petits (icônes base64)
        if url.starts_with("data:") {
            return url.len() > 1000; // Garder seulement les grandes images base64
        }

        true
    }

    async fn analyze_images(&self, image_urls: Vec<String>) -> Result<Vec<ImageInfo>> {
        let semaphore = Arc::new(Semaphore::new(self.args.concurrency));
        let client = &self.client;
        let download = self.args.download;
        let download_dir = &self.args.download_dir;

        if download {
            fs::create_dir_all(download_dir)?;
        }

        let progress = if self.args.quiet {
            ProgressBar::hidden()
        } else {
            let pb = ProgressBar::new(image_urls.len() as u64);
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.green} [{elapsed}] [{bar:40.cyan/blue}] {pos}/{len} Analyse images...")
                    .unwrap()
                    .progress_chars("█▓▒░"),
            );
            pb
        };

        let results: Vec<Option<ImageInfo>> = stream::iter(image_urls)
            .map(|url| {
                let semaphore = semaphore.clone();
                let client = client.clone();
                let download_dir = download_dir.to_string();
                let progress = progress.clone();

                async move {
                    let _permit = semaphore.acquire().await.unwrap();
                    progress.inc(1);

                    let result = analyze_web_image(&client, &url, download, &download_dir).await;
                    result.ok()
                }
            })
            .buffer_unordered(self.args.concurrency)
            .collect()
            .await;

        progress.finish_and_clear();

        Ok(results.into_iter().flatten().collect())
    }

    fn generate_statistics(
        &self,
        images: &[ImageInfo],
        pages_crawled: usize,
        downloaded: usize,
        duration: Duration,
    ) -> ScanStatistics {
        let total_size: u64 = images.iter().map(|i| i.size_bytes).sum();
        let duration_secs = duration.as_secs_f64();

        let mut format_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for img in images {
            *format_counts.entry(img.extension.clone()).or_insert(0) += 1;
        }

        let mut formats_found: Vec<FormatCount> = format_counts
            .into_iter()
            .map(|(format, count)| FormatCount { format, count })
            .collect();
        formats_found.sort_by(|a, b| b.count.cmp(&a.count));

        ScanStatistics {
            scan_type: "web".to_string(),
            total_files_scanned: images.len(),
            total_folders_scanned: 0,
            images_found: images.len(),
            total_size_bytes: total_size,
            total_size_formatted: format_size(total_size),
            scan_duration_seconds: duration_secs,
            files_per_second: images.len() as f64 / duration_secs.max(0.001),
            scan_date: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            source_path: self.args.url.clone(),
            formats_found,
            pages_crawled: Some(pages_crawled),
            images_downloaded: if self.args.download { Some(downloaded) } else { None },
        }
    }
}

async fn analyze_web_image(client: &Client, url: &str, download: bool, download_dir: &str) -> Result<ImageInfo> {
    // HEAD request pour obtenir les métadonnées
    let head_response = client.head(url).send().await;
    
    let (size, mime_type) = if let Ok(resp) = head_response {
        let size = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let mime = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown")
            .to_string();

        (size, mime)
    } else {
        (0, "unknown".to_string())
    };

    let parsed_url = Url::parse(url)?;
    let filename = parsed_url
        .path_segments()
        .and_then(|s| s.last())
        .unwrap_or("unknown")
        .to_string();

    let extension = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_lowercase()
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();

    let parent_folder = parsed_url
        .path_segments()
        .map(|s| {
            let segments: Vec<_> = s.collect();
            if segments.len() > 1 {
                segments[..segments.len() - 1].join("/")
            } else {
                "/".to_string()
            }
        })
        .unwrap_or_else(|| "/".to_string());

    let mut downloaded_flag = None;

    if download && size > 0 {
        match client.get(url).send().await {
            Ok(response) => {
                if let Ok(bytes) = response.bytes().await {
                    let safe_filename = filename.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");
                    let filepath = format!("{}/{}", download_dir, safe_filename);
                    if let Ok(mut file) = File::create(&filepath) {
                        if file.write_all(&bytes).is_ok() {
                            downloaded_flag = Some(true);
                        }
                    }
                }
            }
            Err(_) => {
                downloaded_flag = Some(false);
            }
        }
    }

    let is_image = mime_type.starts_with("image/");

    Ok(ImageInfo {
        full_path: url.to_string(),
        filename,
        extension,
        mime_type,
        size_bytes: size,
        size_formatted: format_size(size),
        parent_folder,
        modified_date: "N/A".to_string(),
        magic_verified: is_image,
        source_url: Some(url.to_string()),
        downloaded: downloaded_flag,
    })
}

// ============================================================================
// SCANNER AZURE BLOB
// ============================================================================

pub struct AzureScanner {
    args: AzureArgs,
    client: Client,
}

impl AzureScanner {
    pub fn new(args: AzureArgs) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(60))
            .build()?;

        Ok(Self { args, client })
    }

    pub async fn run(&self) -> Result<ScanReport> {
        let start_time = Instant::now();

        println!("[*] AZURE BLOB scan started...");
        println!("    Container: {}", self.args.url);
        if let Some(ref prefix) = self.args.prefix {
            println!("    Prefix: {}", prefix);
        }
        println!();

        let blobs = self.list_blobs().await?;
        println!("    [+] {} blobs found", blobs.len());

        let images: Vec<ImageInfo> = blobs
            .into_iter()
            .filter(|b| is_image_blob(&b.filename))
            .collect();

        println!("    [+] {} images detected", images.len());

        let downloaded_count = if self.args.download {
            self.download_images(&images).await?
        } else {
            0
        };

        let duration = start_time.elapsed();
        let statistics = self.generate_statistics(&images, downloaded_count, duration);

        let report = ScanReport { statistics, images };
        export_report(&self.args.output, &self.args.format, &report)?;

        Ok(report)
    }

    async fn list_blobs(&self) -> Result<Vec<ImageInfo>> {
        // Parser l'URL Azure et construire l'URL de liste
        let base_url = Url::parse(&self.args.url)?;
        
        // Ajouter les paramètres de liste
        let mut list_url = base_url.clone();
        list_url.query_pairs_mut()
            .append_pair("restype", "container")
            .append_pair("comp", "list");

        if let Some(ref prefix) = self.args.prefix {
            list_url.query_pairs_mut().append_pair("prefix", prefix);
        }

        let response = self.client.get(list_url.as_str()).send().await?;
        let body = response.text().await?;

        // Parser le XML de réponse Azure
        let mut images = Vec::new();
        
        // Regex simple pour extraire les noms des blobs
        let name_regex = Regex::new(r"<Name>([^<]+)</Name>").unwrap();
        let size_regex = Regex::new(r"<Content-Length>(\d+)</Content-Length>").unwrap();
        let type_regex = Regex::new(r"<Content-Type>([^<]+)</Content-Type>").unwrap();

        let names: Vec<_> = name_regex.captures_iter(&body).map(|c| c[1].to_string()).collect();
        let sizes: Vec<_> = size_regex.captures_iter(&body).map(|c| c[1].parse::<u64>().unwrap_or(0)).collect();
        let types: Vec<_> = type_regex.captures_iter(&body).map(|c| c[1].to_string()).collect();

        for (i, name) in names.iter().enumerate() {
            let size = sizes.get(i).copied().unwrap_or(0);
            let mime = types.get(i).cloned().unwrap_or_default();

            let filename = name.rsplit('/').next().unwrap_or(name).to_string();
            let extension = filename.rsplit('.').next().unwrap_or("").to_lowercase();
            let parent = if name.contains('/') {
                name.rsplit_once('/').map(|(p, _)| p.to_string()).unwrap_or_default()
            } else {
                String::new()
            };

            let blob_url = format!("{}/{}", self.args.url.trim_end_matches('/'), name);

            images.push(ImageInfo {
                full_path: blob_url.clone(),
                filename,
                extension,
                mime_type: mime,
                size_bytes: size,
                size_formatted: format_size(size),
                parent_folder: parent,
                modified_date: "N/A".to_string(),
                magic_verified: false,
                source_url: Some(blob_url),
                downloaded: None,
            });
        }

        Ok(images)
    }

    async fn download_images(&self, images: &[ImageInfo]) -> Result<usize> {
        fs::create_dir_all(&self.args.download_dir)?;

        let progress = if self.args.quiet {
            ProgressBar::hidden()
        } else {
            let pb = ProgressBar::new(images.len() as u64);
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.green} [{elapsed}] [{bar:40.cyan/blue}] {pos}/{len} Downloading...")
                    .unwrap(),
            );
            pb
        };

        let semaphore = Arc::new(Semaphore::new(self.args.concurrency));

        let results: Vec<bool> = stream::iter(images.iter())
            .map(|img| {
                let semaphore = semaphore.clone();
                let client = self.client.clone();
                let download_dir = self.args.download_dir.clone();
                let progress = progress.clone();

                async move {
                    let _permit = semaphore.acquire().await.unwrap();
                    progress.inc(1);

                    if let Some(ref url) = img.source_url {
                        if let Ok(response) = client.get(url).send().await {
                            if let Ok(bytes) = response.bytes().await {
                                let safe_name = img.filename.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");
                                let path = format!("{}/{}", download_dir, safe_name);
                                if let Ok(mut file) = File::create(&path) {
                                    return file.write_all(&bytes).is_ok();
                                }
                            }
                        }
                    }
                    false
                }
            })
            .buffer_unordered(self.args.concurrency)
            .collect()
            .await;

        progress.finish_and_clear();

        let downloaded = results.iter().filter(|&&r| r).count();
        Ok(downloaded)
    }

    fn generate_statistics(&self, images: &[ImageInfo], downloaded: usize, duration: Duration) -> ScanStatistics {
        let total_size: u64 = images.iter().map(|i| i.size_bytes).sum();
        let duration_secs = duration.as_secs_f64();

        let mut format_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for img in images {
            *format_counts.entry(img.extension.clone()).or_insert(0) += 1;
        }

        let mut formats_found: Vec<FormatCount> = format_counts
            .into_iter()
            .map(|(format, count)| FormatCount { format, count })
            .collect();
        formats_found.sort_by(|a, b| b.count.cmp(&a.count));

        ScanStatistics {
            scan_type: "azure".to_string(),
            total_files_scanned: images.len(),
            total_folders_scanned: 0,
            images_found: images.len(),
            total_size_bytes: total_size,
            total_size_formatted: format_size(total_size),
            scan_duration_seconds: duration_secs,
            files_per_second: images.len() as f64 / duration_secs.max(0.001),
            scan_date: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            source_path: self.args.url.clone(),
            formats_found,
            pages_crawled: None,
            images_downloaded: if self.args.download { Some(downloaded) } else { None },
        }
    }
}

fn is_image_blob(filename: &str) -> bool {
    let lower = filename.to_lowercase();
    IMAGE_EXTENSIONS.iter().any(|ext| lower.ends_with(&format!(".{}", ext)))
}

// ============================================================================
// FONCTIONS UTILITAIRES
// ============================================================================

fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    const TB: u64 = GB * 1024;

    if bytes >= TB {
        format!("{:.2} TB", bytes as f64 / TB as f64)
    } else if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} bytes", bytes)
    }
}

fn export_report(output: &str, format: &OutputFormat, report: &ScanReport) -> Result<()> {
    match format {
        OutputFormat::Csv => export_csv(output, report)?,
        OutputFormat::Json => export_json(output, report)?,
        OutputFormat::Text => export_text(output, report)?,
        OutputFormat::All => {
            export_csv(output, report)?;
            export_json(output, report)?;
            export_text(output, report)?;
        }
    }
    Ok(())
}

fn export_csv(output: &str, report: &ScanReport) -> Result<()> {
    let filename = format!("{}.csv", output);
    let file = File::create(&filename).context(format!("Cannot create {}", filename))?;
    let mut writer = CsvWriter::from_writer(BufWriter::new(file));

    // CSV Header - Path is first column, then filename
    writer.write_record(&[
        "Path",
        "Filename",
        "Extension",
        "MIME Type",
        "Size (bytes)",
        "Size (human)",
        "Full Path",
        "Modified Date",
        "Magic Verified",
        "Source URL",
        "Downloaded",
    ])?;

    for img in &report.images {
        writer.write_record(&[
            &img.parent_folder,
            &img.filename,
            &img.extension,
            &img.mime_type,
            &img.size_bytes.to_string(),
            &img.size_formatted,
            &img.full_path,
            &img.modified_date,
            &img.magic_verified.to_string(),
            img.source_url.as_deref().unwrap_or(""),
            &img.downloaded.map(|d| d.to_string()).unwrap_or_default(),
        ])?;
    }

    writer.flush()?;
    println!("    [>] CSV exported: {}", filename);
    Ok(())
}

fn export_json(output: &str, report: &ScanReport) -> Result<()> {
    let filename = format!("{}.json", output);
    let file = File::create(&filename).context(format!("Cannot create {}", filename))?;
    serde_json::to_writer_pretty(BufWriter::new(file), report)?;
    println!("    [>] JSON exported: {}", filename);
    Ok(())
}

fn export_text(output: &str, report: &ScanReport) -> Result<()> {
    let filename = format!("{}.txt", output);
    let content: String = report.images.iter().map(|i| i.full_path.clone()).collect::<Vec<_>>().join("\n");
    fs::write(&filename, content)?;
    println!("    [>] TXT exported: {}", filename);
    Ok(())
}

fn print_summary(report: &ScanReport) {
    println!();
    println!("{}", "=".repeat(60));
    println!("SCAN SUMMARY ({})", report.statistics.scan_type.to_uppercase());
    println!("{}", "=".repeat(60));
    println!("    Files scanned:       {}", report.statistics.total_files_scanned);
    if report.statistics.total_folders_scanned > 0 {
        println!("    Folders traversed:   {}", report.statistics.total_folders_scanned);
    }
    if let Some(pages) = report.statistics.pages_crawled {
        println!("    Pages crawled:       {}", pages);
    }
    println!("    Images found:        {}", report.statistics.images_found);
    println!("    Total size:          {}", report.statistics.total_size_formatted);
    println!("    Duration:            {:.2}s", report.statistics.scan_duration_seconds);
    println!("    Speed:               {:.0} files/sec", report.statistics.files_per_second);

    if let Some(downloaded) = report.statistics.images_downloaded {
        println!("    Images downloaded:   {}", downloaded);
    }

    if !report.statistics.formats_found.is_empty() {
        println!("\n    Formats detected:");
        for fmt in report.statistics.formats_found.iter().take(10) {
            println!("      - {}: {} files", fmt.format.to_uppercase(), fmt.count);
        }
    }

    println!("{}", "=".repeat(60));
    println!("[+] Scan completed successfully!");
}

// ============================================================================
// MAIN
// ============================================================================

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let args = Args::parse();

    let report = match args.command {
        Commands::Local(local_args) => {
            let scanner = LocalScanner::new(local_args)?;
            scanner.run()?
        }
        Commands::Web(web_args) => {
            let scanner = WebScanner::new(web_args)?;
            scanner.run().await?
        }
        Commands::Azure(azure_args) => {
            let scanner = AzureScanner::new(azure_args)?;
            scanner.run().await?
        }
    };

    print_summary(&report);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_size() {
        assert_eq!(format_size(500), "500 bytes");
        assert_eq!(format_size(1024), "1.00 KB");
        assert_eq!(format_size(1_048_576), "1.00 MB");
    }

    #[test]
    fn test_image_extensions() {
        assert!(IMAGE_EXTENSIONS.contains(&"jpg"));
        assert!(IMAGE_EXTENSIONS.contains(&"png"));
        assert!(!IMAGE_EXTENSIONS.contains(&"pdf"));
    }

    #[test]
    fn test_is_image_blob() {
        assert!(is_image_blob("photo.jpg"));
        assert!(is_image_blob("image.PNG"));
        assert!(!is_image_blob("document.pdf"));
    }
}
