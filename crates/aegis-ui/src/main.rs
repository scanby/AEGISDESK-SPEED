fn main() {
    if let Err(error) = aegis_ui::run() {
        eprintln!("error de UI: {}", error);
        std::process::exit(1);
    }
}
