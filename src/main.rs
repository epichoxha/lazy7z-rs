use std::env;
use std::process::{Command, exit, Stdio};
use std::path::{Path, PathBuf};
use rand::Rng;
use rand::thread_rng;
use std::io::{self};
use std::fs;
use std::collections::HashMap;
use walkdir::WalkDir;
use chrono::{DateTime, Local};
use blake3;

fn get_timestamp() -> String {
    let now: DateTime<Local> = Local::now();
    format!("[{}]", now.format("%Y-%m-%d %H:%M:%S"))
}

fn log_message(message: &str) {
    println!("{} {}", get_timestamp(), message);
}

fn log_error(message: &str) {
    eprintln!("{} ERROR: {}", get_timestamp(), message);
}

fn print_help() {
    println!("Usage: lazy7z-rs <filename_or_directory>");
    println!("Compresses the given file/folder into a 7z archive with encryption.");
    println!();
    println!("Arguments:");
    println!("  <filename_or_directory>    The file or directory to compress.");
    println!();
    println!("Options:");
    println!("  --help                     Show this help and exit.");
}

fn check_path_exists(path: &str) -> bool {
    fs::metadata(path).is_ok()
}

fn check_7z_available() -> bool {
    Command::new("7z")
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn validate_path(path: &str) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    
    if !metadata.is_file() && !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Path is neither a file nor directory"
        ));
    }
    
    Ok(())
}

// Generates a random 18-character complex password
fn generate_complexpass() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{}|;:,.<>";
    let mut rng = thread_rng();
    
    (0..18)
        .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
        .collect()
}

// Calculate BLAKE3 hash of a file (more secure and faster than SHA384)
fn calculate_file_hash(file_path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(file_path)?;
    let mut hasher = blake3::Hasher::new();
    io::copy(&mut file, &mut hasher)?;
    let hash = hasher.finalize();
    Ok(hash.to_string())
}

// Calculate BLAKE3 hashes for all files in a directory recursively
fn calculate_directory_hashes(path: &str) -> io::Result<HashMap<String, String>> {
    let mut hashes = HashMap::new();
    
    log_message(&format!("Calculating BLAKE3 hashes for directory: {}", path));
    
    for entry in WalkDir::new(path)
        .follow_links(true)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let file_path = entry.path();
        match calculate_file_hash(file_path) {
            Ok(hash) => {
                let relative_path = file_path.strip_prefix(path)
                    .unwrap_or(file_path)
                    .to_string_lossy()
                    .to_string();
                
                let relative_path_clone = relative_path.clone();
                hashes.insert(relative_path, hash.clone());
                
                log_message(&format!("  {}: {}", relative_path_clone, &hash[..16]));
            }
            Err(e) => {
                log_error(&format!("Failed to hash {}: {}", file_path.display(), e));
            }
        }
    }
    
    Ok(hashes)
}

// Calculate BLAKE3 hash for a single file
fn calculate_single_file_hash(path: &str) -> io::Result<HashMap<String, String>> {
    let mut hashes = HashMap::new();
    let file_path = Path::new(path);
    
    log_message(&format!("Calculating BLAKE3 for single file: {}", path));
    
    match calculate_file_hash(file_path) {
        Ok(hash) => {
            let file_name = file_path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            
            let file_name_clone = file_name.clone();
            hashes.insert(file_name, hash.clone());
            log_message(&format!("  {}: {}", file_name_clone, &hash[..16]));
        }
        Err(e) => {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("Failed to hash {}: {}", path, e)
            ));
        }
    }
    
    Ok(hashes)
}

// Create a checksum file that will be included in the 7z archive
fn create_internal_checksum_file(hashes: &HashMap<String, String>, source_path: &str) -> io::Result<String> {
    let checksum_filename = if Path::new(source_path).is_dir() {
        // For directories, use the directory name for the checksum file
        let dir_name = Path::new(source_path)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        format!("{}_BLAKE3SUMS.txt", dir_name)
    } else {
        // For single files, use the file stem
        let file_stem = Path::new(source_path)
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        format!("{}_BLAKE3SUMS.txt", file_stem)
    };
    
    let mut content = String::new();
    content.push_str(&format!("BLAKE3 Checksums - Generated: {}\n", Local::now().format("%Y-%m-%d %H:%M:%S")));
    content.push_str(&format!("Source: {}\n", source_path));
    content.push_str(&"=".repeat(80));
    content.push_str("\n\n");
    
    let mut sorted_files: Vec<&String> = hashes.keys().collect();
    sorted_files.sort();
    
    for file_path in sorted_files {
        content.push_str(&format!("{}  {}\n", hashes[file_path], file_path));
    }
    
    // Write to temporary file
    let temp_dir = env::temp_dir();
    let temp_file_path = temp_dir.join(&checksum_filename);
    
    fs::write(&temp_file_path, content)?;
    log_message(&format!("Created internal checksum file: {}", checksum_filename));
    
    Ok(temp_file_path.to_string_lossy().to_string())
}

fn lazy7z(path: &str) -> io::Result<()> {
    // Generate a random password
    let pass = generate_complexpass();
    log_message(&format!("7z password generated: {}", pass));

    // Calculate hashes before compression
    log_message("Calculating BLAKE3 checksums before compression...");
    let hashes = if Path::new(path).is_dir() {
        calculate_directory_hashes(path)?
    } else {
        calculate_single_file_hash(path)?
    };

    log_message(&format!("Calculated hashes for {} files", hashes.len()));

    // Create internal checksum file that will be included in the archive
    let checksum_file_path = create_internal_checksum_file(&hashes, path)?;

    // Determine output archive name
    let path_buf = PathBuf::from(path);
    let file_stem = path_buf
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(path);
    
    let archive_name = format!("{}.7z", file_stem);
    log_message(&format!("Creating archive: {}", archive_name));

    // Run the 7z command - include both the original files and the checksum file
    let status = Command::new("7z")
        .arg("a")
        .arg("-mx=9")
        .arg("-mhe=on")
        .arg("-p".to_owned() + &pass)
        .arg(&archive_name)
        .arg(path)
        .arg(&checksum_file_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .status()?;

    if !status.success() {
        // Clean up temporary checksum file on failure
        let _ = fs::remove_file(&checksum_file_path);
        return Err(io::Error::new(
            io::ErrorKind::Other, 
            "7z command failed during compression"
        ));
    }

    // Clean up temporary checksum file after successful compression
    fs::remove_file(&checksum_file_path)?;
    log_message("Temporary checksum file cleaned up");

    log_message("Compression completed successfully");

    // Verify the archive if possible
    log_message("Verifying archive integrity...");
    let verify_status = Command::new("7z")
        .arg("t")
        .arg("-p".to_owned() + &pass)
        .arg(&archive_name)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;

    if verify_status.success() {
        log_message("Archive verification passed");
    } else {
        log_error("Archive verification failed!");
    }

    // Print summary
    log_message(&format!("Summary:"));
    log_message(&format!("  Archive: {}", archive_name));
    log_message(&format!("  Password: {}", pass));
    log_message(&format!("  Files processed: {}", hashes.len()));
    log_message(&format!("  Checksums included in archive: Yes"));
    log_message(&format!("  Hash algorithm: BLAKE3"));

    Ok(())
}

fn main() -> io::Result<()> {
    // Collect command-line arguments
    let args: Vec<String> = env::args().collect();

    // Check if the number of arguments is correct
    if args.len() != 2 {
        print_help();
        exit(1);
    }

    if args[1] == "--help" {
        print_help();
        return Ok(());
    }

    // Extract the path argument
    let path = &args[1];

    // Check if the path exists
    if !check_path_exists(path) {
        log_error(&format!("Path '{}' does not exist.", path));
        exit(1);
    }

    // Validate the path
    if let Err(e) = validate_path(path) {
        log_error(&format!("Invalid path: {}", e));
        exit(1);
    }

    // Check if 7z is available
    if !check_7z_available() {
        log_error("7z is not available in PATH. Please install 7-zip.");
        exit(1);
    }

    log_message(&format!("Starting compression of: {}", path));

    // Call the lazy7z function
    if let Err(e) = lazy7z(path) {
        log_error(&format!("Compression failed: {}", e));
        exit(1);
    }

    log_message("Process completed successfully!");
    Ok(())
}
