//! Types & pure-ASCII renderers for `vesper up` (7-day waste & near-miss report),
//! `vesper card` (cache-adjusted honest badge), and lazy `vesper top` (`ratatui`/`crossterm`
//! initialized strictly on `top` invocation).

use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vesper_core::policy::NetSavedBreakdown;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearMissSummary {
    pub total_interceptions: u64,
    pub g1_secret_blocks: u64,
    pub g3_destructive_blocks: u64,
    pub g6_protected_path_blocks: u64,
    pub retry_loops_broken: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpReport {
    pub version: String,
    pub window_days: u32,
    pub active_hosts: Vec<String>,
    pub startup_rule_bytes: u64,
    pub savings: NetSavedBreakdown,
    pub near_misses: NearMissSummary,
}

impl UpReport {
    pub fn sample_m0_baseline(version: &str) -> Self {
        Self {
            version: version.to_string(),
            window_days: 7,
            active_hosts: vec!["claude-code".to_string(), "codex".to_string(), "cursor".to_string()],
            startup_rule_bytes: 0,
            savings: NetSavedBreakdown::compute(0, 0, 0, 0),
            near_misses: NearMissSummary {
                total_interceptions: 0,
                g1_secret_blocks: 0,
                g3_destructive_blocks: 0,
                g6_protected_path_blocks: 0,
                retry_loops_broken: 0,
            },
        }
    }
}

/// Renders a crisp pure-ASCII 7-day waste & near-miss report for `vesper up`.
pub fn render_up_ascii(rep: &UpReport) -> String {
    let hosts = if rep.active_hosts.is_empty() {
        "none".to_string()
    } else {
        rep.active_hosts.join(", ")
    };
    format!(
        "VesperOS v{} -- {}-Day Context Waste & Safety Near-Miss Report\n\
         Active Hosts      : {}\n\
         Startup Context   : {} B static rules/memory\n\
         Gross Saved       : {} tokens ({} uncached @ 1.0x, {} cached-read @ 0.10x)\n\
         Recall & Retries  : -{} recall tokens, -{} retry-60s penalty tokens\n\
         Net Honest Saved  : {} token-equivalents\n\
         Safety Near-Misses: {} blocked (G1={}, G3={}, G6={}) | Retry Loops Broken: {}",
        rep.version,
        rep.window_days,
        hosts,
        rep.startup_rule_bytes,
        rep.savings.gross_raw_saved_tokens,
        rep.savings.uncached_saved_tokens,
        rep.savings.cached_read_saved_tokens,
        rep.savings.recall_spent_tokens,
        rep.savings.retry_penalty_tokens,
        rep.savings.net_honest_tokens,
        rep.near_misses.total_interceptions,
        rep.near_misses.g1_secret_blocks,
        rep.near_misses.g3_destructive_blocks,
        rep.near_misses.g6_protected_path_blocks,
        rep.near_misses.retry_loops_broken,
    )
}

/// Renders a compact pure-ASCII cache-adjusted honest badge for `vesper card`.
pub fn render_card_ascii(rep: &UpReport) -> String {
    format!(
        "+--------------------------------------------------------------+\n\
         | VesperOS v{:<10} Cache-Adjusted Honest Savings Card      |\n\
         +--------------------------------------------------------------+\n\
         | Uncached Saved (1.00x) : {:>12} tok                    |\n\
         | Cache-Read     (0.10x) : {:>12} tok (raw)              |\n\
         | Recall + 60s Penalty   : {:>12} tok                    |\n\
         | NET HONEST SAVED       : {:>12} tok-eq                 |\n\
         | Near-Miss Interceptions: {:>12}                        |\n\
         +--------------------------------------------------------------+",
        rep.version,
        rep.savings.uncached_saved_tokens,
        rep.savings.cached_read_saved_tokens,
        -(i128::from(rep.savings.recall_spent_tokens) + i128::from(rep.savings.retry_penalty_tokens)),
        rep.savings.net_honest_tokens,
        rep.near_misses.total_interceptions,
    )
}

/// Draws the `vesper top` HUD frame into any `ratatui::Frame` (testable headlessly).
pub fn draw_top_frame(frame: &mut ratatui::Frame<'_>, rep: &UpReport) {
    use ratatui::layout::{Constraint, Direction, Layout};
    use ratatui::widgets::{Block, Borders, Paragraph};

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(frame.area());

    let header = Paragraph::new(format!(
        "VesperOS v{} Live HUD (press 'q' to quit)",
        rep.version
    ))
    .block(Block::default().borders(Borders::ALL).title("vesper top"));
    frame.render_widget(header, chunks[0]);

    let body = Paragraph::new(render_up_ascii(rep)).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Cache-Honest Ledger & Near-Misses"),
    );
    frame.render_widget(body, chunks[1]);
}

/// Lazily initializes `crossterm` + `ratatui` ONLY when `vesper top` is explicitly invoked.
/// When `once` is `true` (or stdout is not a TTY), renders a single headless snapshot cleanly.
pub fn run_top_lazy(rep: &UpReport, once: bool) -> io::Result<Option<String>> {
    use crossterm::cursor::{Hide, MoveTo, Show};
    use crossterm::event::{self, Event, KeyCode};
    use crossterm::terminal::{
        self, disable_raw_mode, enable_raw_mode, Clear, ClearType, EnterAlternateScreen,
        LeaveAlternateScreen,
    };
    use crossterm::tty::IsTty;
    use crossterm::ExecutableCommand;
    use io::Write;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    let render_snapshot = |cols: u16, rows: u16| -> io::Result<Vec<String>> {
        let backend = TestBackend::new(cols.max(40), rows.max(10));
        let mut terminal = Terminal::new(backend)?;
        terminal.draw(|f| draw_top_frame(f, rep))?;
        let buf = terminal.backend().buffer();
        let mut lines = Vec::with_capacity(buf.area.height as usize);
        for y in 0..buf.area.height {
            let mut row = String::with_capacity(buf.area.width as usize);
            for x in 0..buf.area.width {
                row.push_str(buf[(x, y)].symbol());
            }
            lines.push(row.trim_end().to_string());
        }
        Ok(lines)
    };

    if once || !io::stdout().is_tty() {
        let lines = render_snapshot(76, 14)?;
        return Ok(Some(lines.join("\n")));
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(EnterAlternateScreen)?;
    stdout.execute(Hide)?;

    let loop_res = (|| -> io::Result<()> {
        loop {
            let (cols, rows) = terminal::size().unwrap_or((80, 24));
            let lines = render_snapshot(cols, rows)?;
            stdout.execute(Clear(ClearType::All))?;
            for (idx, line) in lines.iter().enumerate() {
                stdout.execute(MoveTo(0, idx as u16))?;
                stdout.write_all(line.as_bytes())?;
            }
            stdout.flush()?;

            if event::poll(Duration::from_millis(250))? {
                if let Event::Key(key) = event::read()? {
                    if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                        break;
                    }
                }
            }
        }
        Ok(())
    })();

    let _ = stdout.execute(Show);
    let _ = stdout.execute(LeaveAlternateScreen);
    let _ = disable_raw_mode();
    loop_res?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_honest_up_card_and_headless_ratatui_top() {
        let rep = UpReport {
            version: "0.0.10".to_string(),
            window_days: 7,
            active_hosts: vec!["claude-code".to_string()],
            startup_rule_bytes: 2048,
            savings: NetSavedBreakdown::compute(1_500, 10_000, 200, 100),
            near_misses: NearMissSummary {
                total_interceptions: 4,
                g1_secret_blocks: 2,
                g3_destructive_blocks: 1,
                g6_protected_path_blocks: 1,
                retry_loops_broken: 1,
            },
        };

        let up_txt = render_up_ascii(&rep);
        assert!(up_txt.contains("2200 token-equivalents"));
        assert!(up_txt.chars().all(|c| c.is_ascii()));

        let card_txt = render_card_ascii(&rep);
        assert!(card_txt.contains("2200 tok-eq"));
        assert!(card_txt.chars().all(|c| c.is_ascii()));

        let top_txt = run_top_lazy(&rep, true)
            .expect("headless top")
            .expect("rendered snapshot");
        assert!(top_txt.contains("vesper top"));
        assert!(top_txt.contains("2200 token-equivalents"));
    }
}
