//! Reproducible virtual HTTP multi-file demo. No host network connections.
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project,
    http::{Config, Path},
};
use std::{io::Cursor, net::Ipv4Addr, path::PathBuf};
fn main() {
    let destination = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .expect("stage21_web <new-file.cnl>");
    assert!(
        !destination.exists(),
        "Refusing to overwrite an existing project"
    );
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 180 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        node
    };
    let pc = add(Profile::Computer, "Browser-PC", 80);
    let switch = add(Profile::Switch, "LAN-Switch", 360);
    let server = add(Profile::Server, "HTTP-Server", 640);
    for (a, b, port) in [(pc, switch, 0), (server, switch, 1)] {
        project
            .apply(Command::Connect {
                a: Endpoint { node: a, port: 0 },
                b: Endpoint { node: b, port },
                cable: None,
            })
            .unwrap();
    }
    for (node, last) in [(pc, 10), (server, 20)] {
        project
            .set_running_host_ipv4(
                node,
                Some(HostIpv4::new(Ipv4Addr::new(192, 168, 50, last), 24).unwrap()),
            )
            .unwrap();
    }
    let mut config = Config {
        enabled: true,
        ..Default::default()
    };
    let html = r#"<!DOCTYPE html><html><head><title>NetLab · virtual web</title><link rel="stylesheet" href="styles/site.css"></head><body><main class="card"><h1>NetLab Web Lab</h1><p class="lead">This page is served by a virtual HTTP server.</p><img src="assets/banner.png" alt="Packet flow illustration" width="600"><div class="detail"><h2>Independent resources</h2><p>HTML, CSS, PNG and WAV travel through the simulated network.</p><audio src="assets/test.wav" controls></audio><p><a href="docs/about.html">Open the second page →</a></p></div></main></body></html>"#;
    let css = r#"body { background-color: #e8eef5; color: #233548; padding: 18px; } .card { background-color: #ffffff; padding: 22px; border: 1px solid #9cadbd; border-radius: 12px; } h1 { color: #204e88; font-size: 34px; } .lead { color: #406078; font-size: 17px; } .detail { background-color: #f0f7fe; padding: 12px; margin: 8px; border-radius: 8px; } h2 { color: #204e88; font-size: 21px; } a { color: #1857a0; }"#;
    config
        .files
        .put(Path::parse("/index.html").unwrap(), html.into())
        .unwrap();
    config
        .files
        .put(Path::parse("/styles/site.css").unwrap(), css.into())
        .unwrap();
    config.files.put(Path::parse("/docs/about.html").unwrap(),"<h1>About this site</h1><p>All files are stored in the NetLab server.</p><p><a href='../index.html'>Back to home</a></p>".into()).unwrap();
    let pixels = image::RgbaImage::from_fn(600, 180, |x, y| {
        let (r, g, b) = (20 + (x / 15) as u8, 55 + (y / 4) as u8, 105 + (x / 8) as u8);
        let wire = (y.abs_diff(90) < 3 && x > 30 && x < 570) || (x % 85 < 8 && y.abs_diff(90) < 22);
        image::Rgba(if wire {
            [116, 220, 190, 255]
        } else {
            [r, g, b, 255]
        })
    });
    let mut cursor = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(pixels)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .unwrap();
    config
        .files
        .put_bytes(
            Path::parse("/assets/banner.png").unwrap(),
            cursor.into_inner(),
        )
        .unwrap();
    // An ordinary PCM WAV with silence for media-transfer testing, no music.
    let samples = vec![0u8; 8000];
    let mut wave = b"RIFF".to_vec();
    wave.extend_from_slice(&(36 + samples.len() as u32).to_le_bytes());
    wave.extend_from_slice(b"WAVEfmt ");
    wave.extend_from_slice(&16u32.to_le_bytes());
    wave.extend_from_slice(&1u16.to_le_bytes());
    wave.extend_from_slice(&1u16.to_le_bytes());
    wave.extend_from_slice(&8000u32.to_le_bytes());
    wave.extend_from_slice(&8000u32.to_le_bytes());
    wave.extend_from_slice(&1u16.to_le_bytes());
    wave.extend_from_slice(&8u16.to_le_bytes());
    wave.extend_from_slice(b"data");
    wave.extend_from_slice(&(samples.len() as u32).to_le_bytes());
    wave.extend_from_slice(&samples);
    config
        .files
        .put_bytes(Path::parse("/assets/test.wav").unwrap(), wave)
        .unwrap();
    project
        .set_running_http_config(server, Some(config))
        .unwrap();
    netlab_project_format::save(&destination, &project).unwrap();
    let opened = netlab_project_format::read_from(std::fs::File::open(&destination).unwrap())
        .unwrap()
        .project;
    assert_eq!(opened, project);
    println!(
        "Saved: {} · virtual browser http://192.168.50.20/",
        destination.display()
    );
}
