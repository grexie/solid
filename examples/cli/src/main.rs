use std::env;
use std::fs;

fn main() {
    let args: Vec<String> = env::args().collect();
    if let Ok(banner) = fs::read_to_string("/public/banner.txt") {
        println!("{}", banner.trim());
    } else {
        println!("Solid CLI Demo (running unpackaged)");
    }

    let name = args.get(1).map(|s| s.as_str()).unwrap_or("world");
    println!("Hello, {name}!");
    println!("Args: {:?}", &args[1..]);
}
