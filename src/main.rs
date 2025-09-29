use std::env;
use std::process::{Command, exit, Stdio};
use std::path::{Path, PathBuf};
use rand::Rng;
use rand::seq::SliceRandom;
use rand::thread_rng;
use std::io::{self, Write};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use sha2::{Sha384, Digest};
use std::collections::HashMap;
use walkdir::WalkDir;

fn get_timestamp() -> String {
    let start = SystemTime::now();
    let since_epoch = start.duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("[{:?}]", since_epoch)
}

fn log_message(message: &str) {
    println!("{} {}", get_timestamp(), message);
}

fn log_error(message: &str) {
    eprintln!("{} ERROR: {}", get_timestamp(), message);
}

fn print_help() {
    println!("Usage: lazy7z_rs <filename_or_directory>");
    println!("Compresses the given file/folder into a 7z archive with encryption.");
    println!();
    println!("Arguments:");
    println!("  <filename_or_directory>    The file or directory to compress.");
    exit(1);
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

// Calculate SHA384 hash of a file
fn calculate_file_hash(file_path: &Path) -> io::Result<String> {
    log_message(&format!("Calculating SHA384 for: {}", file_path.display()));
    
    let mut file = fs::File::open(file_path)?;
    let mut hasher = Sha384::new();
    io::copy(&mut file, &mut hasher)?;
    let hash = hasher.finalize();
    
    Ok(format!("{:x}", hash))
}

// Calculate SHA384 hashes for all files in a directory recursively
fn calculate_directory_hashes(path: &str) -> io::Result<HashMap<String, String>> {
    let mut hashes = HashMap::new();
    
    log_message(&format!("Calculating SHA384 hashes for directory: {}", path));
    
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
                
                // Clone relative_path before moving it into the hashmap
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

// Calculate SHA384 hash for a single file
fn calculate_single_file_hash(path: &str) -> io::Result<HashMap<String, String>> {
    let mut hashes = HashMap::new();
    let file_path = Path::new(path);
    
    log_message(&format!("Calculating SHA384 for single file: {}", path));
    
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

// Save hashes to a text file
fn save_hashes_to_file(hashes: &HashMap<String, String>, output_path: &str) -> io::Result<()> {
    let hash_file_path = format!("{}.sha384", output_path);
    log_message(&format!("Saving SHA384 hashes to: {}", hash_file_path));
    
    let mut content = String::new();
    content.push_str(&format!("SHA384 checksums for files in: {}\n", output_path));
    content.push_str(&format!("Generated: {}\n\n", get_timestamp()));
    
    for (file_path, hash) in hashes {
        content.push_str(&format!("{}  {}\n", hash, file_path));
    }
    
    fs::write(&hash_file_path, content)?;
    log_message(&format!("SHA384 hashes saved successfully to: {}", hash_file_path));
    
    Ok(())
}

fn lazy7z(path: &str) -> io::Result<()> {
    // Generate a random password
    let pass = generate_complexpass();
    log_message(&format!("7z password generated: {}", pass));

    // Calculate hashes before compression
    log_message("Calculating SHA384 checksums before compression...");
    let hashes = if Path::new(path).is_dir() {
        calculate_directory_hashes(path)?
    } else {
        calculate_single_file_hash(path)?
    };

    log_message(&format!("Calculated hashes for {} files", hashes.len()));

    // Determine output archive name
    let path_buf = PathBuf::from(path);
    let file_stem = path_buf
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(path);
    
    let archive_name = format!("{}.7z", file_stem);
    log_message(&format!("Creating archive: {}", archive_name));

    // Run the 7z command
    let status = Command::new("7z")
        .arg("a")
        .arg("-mx=9")
        .arg("-mhe=on")
        .arg("-p".to_owned() + &pass)
        .arg(&archive_name)
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .status()?;

    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other, 
            "7z command failed during compression"
        ));
    }

    log_message("Compression completed successfully");

    // Save hashes to file
    save_hashes_to_file(&hashes, &archive_name)?;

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
    log_message(&format!("  SHA384 file: {}.sha384", archive_name));

    Ok(())
}

fn main() -> io::Result<()> {
    // Collect command-line arguments
    let args: Vec<String> = env::args().collect();

    // Check if the number of arguments is correct
    if args.len() != 2 {
        print_help();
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