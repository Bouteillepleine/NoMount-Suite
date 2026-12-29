mod absorb;
mod accept;
mod audit;
mod autoconceal;
mod bind;
mod check;
mod blocklist;
mod cli;
mod config;
mod dirshape;
mod doctor;
mod explain;
mod ghost;
mod guard;
mod pathhide;
mod health;
mod json;
mod ksu;
mod manager;
mod modskip;
mod mount;
mod nm;
mod pmcache;
mod public;
mod presets;
mod report;
mod rulestate;
mod statefile;
mod whiteout;

use anyhow::Result;
use clap::Parser;

use cli::{Cli, Commands};

fn main() -> Result<()> {
    unsafe {
        libc::umask(0o077);
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    };

    let cli = Cli::parse();
    // service.sh syncs the cloak itself, and logs it, right after its `uid apply`.
    let resync_ghost = cli::changes_ghost_inputs(&cli.command)
        && std::env::var_os("NM_NO_GHOST_RESYNC").is_none();
    let ask_again = resync_ghost && cli::hides_from_more_apps(&cli.command);
    if cli::serves_injections(&cli.command) && mount::guard_tripped() {
        eprintln!("Error: {}", guard::refusal_now());
        std::process::exit(guard::PARKED_EXIT);
    }
    let r = match cli.command {
        Commands::Mount => mount::run_mount(),
        Commands::Vfs { action } => cli::handlers::handle_vfs(action),
        Commands::Uid { action } => cli::handlers::handle_uid(action),
        Commands::Check { plan, device, json, write, strict } => {
            check::run_check(plan, device, json, write, strict)
        }
        Commands::Accept { id, undo } => accept::run(&id, undo),
        Commands::Plan { json } => mount::run_plan(json),
        Commands::Reload => mount::run_reload(),
        Commands::Absorb { dry_run, include_dirs, early, late, auto } => {
            absorb::run_absorb(dry_run, include_dirs, early, late, auto)
        }
        Commands::Whiteout { action } => match action {
            cli::WhiteoutAction::Add { path, force } => whiteout::add(&path, force),
            cli::WhiteoutAction::Remove { path } => whiteout::remove(&path),
            cli::WhiteoutAction::List => whiteout::list(),
            cli::WhiteoutAction::Apply { early } => whiteout::apply(early),
            cli::WhiteoutAction::Suggest => whiteout::suggest(),
        },
        Commands::Snapshot => health::run_snapshot(),
        Commands::Verify => health::run_verify(),
        Commands::Export { report: true, .. } => report::run(),
        Commands::Export { dir, .. } => health::run_export(dir),
        Commands::Ghost { action } => match action {
            cli::GhostAction::Sync => ghost::run_sync(true),
            cli::GhostAction::List => {
                print!("{}", nm::Nm::new().ghost_list()?);
                Ok(())
            }
        },
        Commands::Pathhide { action } => match action {
            cli::PathhideAction::Sync => pathhide::run_sync(true),
            cli::PathhideAction::List => {
                print!("{}", nm::Nm::new().pathhide_list()?);
                Ok(())
            }
        },
        Commands::Unbind => {
            if bind::teardown_all() {
                Ok(())
            } else {
                anyhow::bail!(
                    "at least one recorded bind could not be undone; its row is kept in \
                     binds.list so a later pass can retry it"
                )
            }
        }
        Commands::Guard { action } => match action {
            cli::GuardAction::Status => guard::run_status(),
            cli::GuardAction::Rearm { turn_off: None } => guard::run_rearm(),
            cli::GuardAction::Rearm { turn_off: Some(id) } => guard::run_turn_off(&id),
            cli::GuardAction::Suspects => guard::run_suspects(),
            cli::GuardAction::Pause => guard::run_pause(),
            cli::GuardAction::Resume => guard::run_resume(),
        },
        Commands::Config { action } => match action {
            cli::ConfigAction::Export { file } => config::run_export(&file),
            cli::ConfigAction::Import { file, dry_run, force } => config::run_import(&file, dry_run, force),
        },
        Commands::Explain { path, as_pkg, json } => explain::run(&path, as_pkg.as_deref(), json),
        Commands::Why { package, json } => explain::run_why(&package, json),
        Commands::Module { action } => match action {
            cli::ModuleAction::List => modskip::run_list(),
            cli::ModuleAction::Skip { id } => modskip::run_skip(&id),
            cli::ModuleAction::Unskip { id } => modskip::run_unskip(&id),
            cli::ModuleAction::Leave { id } => modskip::run_leave(&id),
            cli::ModuleAction::Unleave { id } => modskip::run_unleave(&id),
            cli::ModuleAction::Serve { id } => modskip::run_serve(&id),
            cli::ModuleAction::Takeover { state } => modskip::run_takeover(state.as_deref()),
        },
        Commands::Public { action } => match action {
            cli::PublicAction::List => public::run_list(),
            cli::PublicAction::Add { paths } => public::run_edit(&paths, true),
            cli::PublicAction::Remove { paths } => public::run_edit(&paths, false),
        },
        Commands::Version => {
            println!("nomount v{}", env!("CARGO_PKG_VERSION"));
            let kind = mount::engine_source_word(mount::engine_module_loaded());
            match nm::Nm::new().version_full() {
                Ok((proto, build)) => println!(
                    "engine: {kind} · protocol {proto} · build {}",
                    build.as_deref().unwrap_or("unknown")
                ),
                Err(_) => println!("engine: not responding"),
            }
            Ok(())
        }
    };
    if resync_ghost {
        ghost::sync_quietly(&nm::Nm::new());
    }
    if ask_again {
        autoconceal::request();
    }
    // Already reported line by line; a partial pass is its own exit code, not an error dump.
    if r.as_ref().is_err_and(|e| e.is::<mount::PartialPass>()) {
        std::process::exit(mount::PARTIAL_EXIT);
    }
    if r.as_ref().is_err_and(|e| e.is::<health::Drift>() || e.is::<health::Incomplete>()) {
        std::process::exit(2);
    }
    // One line, cause chain included: a WebUI toast and a boot.log line both show one.
    if let Err(e) = r {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
    Ok(())
}
