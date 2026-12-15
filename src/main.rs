//! Synapse Security CLI 진입점 (`synapse-security.exe`)

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = synapse_security::cli::run_cli(&args);
    std::process::exit(code);
}
