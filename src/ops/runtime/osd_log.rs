//! `MiDeviceService_log.txt` 只读解析器：统计 `OSD is not running!` 近期发生次数与时效。
//!
//! 安全与隐私约束：
//! - 严禁返回或打印任何日志原文；仅输出脱敏路径、文件时间、计数与时效结论。
//! - 拒绝符号链接/重解析点；超长日志仅读取末尾有界窗口（2 MiB）并如实注明。
//! - 缺失、不可访问、空文件与旧日志均显式区分，绝不将未知当正常。

use crate::infra::backup;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// 单次日志解析最多读取末尾 2 MiB，避免超大日志导致高内存占用或卡顿。
pub(super) const MAX_LOG_SCAN_BYTES: u64 = 2 * 1024 * 1024;
/// 近期活跃窗口：10 分钟内。
pub(super) const RECENT_ACTIVE_SECS: i64 = 10 * 60;
/// 近期汇总窗口：1 小时内。
pub(super) const RECENT_HOUR_SECS: i64 = 60 * 60;
/// 旧日志判定阈值：超过 24 小时。
pub(super) const STALE_LOG_SECS: i64 = 24 * 60 * 60;
/// 容忍的轻微时钟超前（60 秒内归入刚发生）；超过 5 分钟判为时钟偏移。
pub(super) const MINOR_FUTURE_TOLERANCE_SECS: i64 = 60;
pub(super) const CLOCK_SKEW_FUTURE_SECS: i64 = 5 * 60;

const OSD_NOT_RUNNING_NEEDLE: &str = "osd is not running!";
const MONITOR_OSD_UTILITY_NEEDLE: &str = "monitorosdutility";
const WAIT_INFINITE_NEEDLE: &str = "wait infinite";
const WAIT_INFINITE_PAREN_NEEDLE: &str = "wait(infinite)";
const WAIT_EXIT_NEEDLE: &str = "exit!";

fn is_wait_infinite_line(lower_line: &str) -> bool {
    lower_line.contains(MONITOR_OSD_UTILITY_NEEDLE)
        && (lower_line.contains(WAIT_INFINITE_NEEDLE)
            || lower_line.contains(WAIT_INFINITE_PAREN_NEEDLE))
}

fn is_wait_exit_line(lower_line: &str) -> bool {
    lower_line.contains(MONITOR_OSD_UTILITY_NEEDLE)
        && (lower_line.contains(WAIT_EXIT_NEEDLE) || lower_line.trim_end().ends_with("exit"))
}

/// 本机墙钟时间戳（无外部时间库依赖，精确到秒）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct LocalTimestamp {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl LocalTimestamp {
    pub(super) fn new(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Option<Self> {
        if !(1970..=2199).contains(&year)
            || !(1..=12).contains(&month)
            || day < 1
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }
        Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// 转换为本机墙钟口径的相对 Unix 秒数（仅用于本机时间差计算）。
    pub(super) fn to_local_epoch_secs(self) -> i64 {
        let days = days_from_civil(
            i64::from(self.year),
            u32::from(self.month),
            u32::from(self.day),
        );
        days * 86_400
            + i64::from(self.hour) * 3_600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }

    pub(super) fn format_ymd_hms(self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// 计算 `now - self`（秒）：正值表示过去，负值表示时间戳超前于当前时钟。
    pub(super) fn age_secs_relative_to(self, now: LocalTimestamp) -> i64 {
        now.to_local_epoch_secs() - self.to_local_epoch_secs()
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant civil-to-days 算法（1970-01-01 为 0）。
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m_adj = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

pub(super) fn format_relative_age(age_secs: i64) -> String {
    if age_secs < -CLOCK_SKEW_FUTURE_SECS {
        let ahead = -age_secs;
        return format!("超前本机时钟约 {}", format_duration_cn(ahead));
    }
    if age_secs < 0 {
        return "刚刚（轻微时钟差）".to_string();
    }
    if age_secs < 5 {
        return "刚刚".to_string();
    }
    format!("约 {}前", format_duration_cn(age_secs))
}

fn format_duration_cn(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{s} 秒")
    } else if s < 3600 {
        let m = s / 60;
        let rem = s % 60;
        if rem == 0 {
            format!("{m} 分钟")
        } else {
            format!("{m} 分 {rem} 秒")
        }
    } else if s < 86_400 {
        let h = s / 3600;
        let m = (s % 3600) / 60;
        if m == 0 {
            format!("{h} 小时")
        } else {
            format!("{h} 小时 {m} 分")
        }
    } else {
        let d = s / 86_400;
        let h = (s % 86_400) / 3600;
        if h == 0 {
            format!("{d} 天")
        } else {
            format!("{d} 天 {h} 小时")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OsdLogFreshness {
    /// 最近 10 分钟内有命中且不早于当前 MiDeviceService 启动时间。
    ActiveRecent,
    /// 最近 24 小时内有命中，但超过 10 分钟未再触发。
    RecentSilent,
    /// 旧日志/历史记录：命中超过 24 小时、早于当前服务启动，或日志文件本身超过 24 小时未更新。
    StaleOldLog,
    /// 日志处于 24 小时内活跃更新状态，且扫描窗口内无 `OSD is not running!` 命中。
    NoHitsFreshLog,
    /// 存在命中，但缺少有效时间戳或时间戳明显超前本机时钟，无法判定时效。
    TimestampUncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OsdMonitorLatestSignal {
    /// 未检测到有效 `OSD is not running!`、`MonitorOSDUtility wait INFINITE` 或 `MonitorOSDUtility Exit!` 信号。
    None,
    /// 本轮服务期内最新有效状态曾进入 `MonitorOSDUtility wait INFINITE`（晚于同轮缺失与退出记录，仍需结合本会话当前版本根目录 `OSDUtility.exe` 核实）。
    WaitInfiniteCurrentRun,
    /// 仅检测到早于当前服务启动或无法核对启动时间的历史 `MonitorOSDUtility wait INFINITE`（不可视为当前等待）。
    WaitInfiniteHistoricalOrUnverified,
    /// 本轮服务期内曾出现更晚的 `MonitorOSDUtility Exit!`，已推翻先前的 `wait INFINITE` 状态。
    MonitorExitedCurrentRun,
    /// 本轮服务期内最新有效状态为 `OSD is not running!`（是否重复由 `recent_10m_hits` / `current_run_osd_hits` 体现）。
    MissingCurrentRun,
    /// 仅检测到历史 `OSD is not running!`（早于当前服务启动或已超过 24 小时）。
    MissingHistorical,
    /// 最新相关记录存在缺少有效时间戳或明显超前本机时钟，无法判定先后与当前状态。
    TimestampUncertain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OsdLogAnalysis {
    pub path_display: String,
    pub file_size_bytes: u64,
    pub scanned_tail_only: bool,
    pub file_modified: Option<LocalTimestamp>,
    pub latest_any_log_ts: Option<LocalTimestamp>,
    pub total_lines_scanned: usize,
    pub total_osd_hits: usize,
    pub hits_without_valid_ts: usize,
    pub future_skew_hits: usize,
    pub recent_10m_hits: usize,
    pub recent_1h_hits: usize,
    pub recent_24h_hits: usize,
    pub current_run_osd_hits: usize,
    pub latest_osd_hit_ts: Option<LocalTimestamp>,
    pub latest_osd_hit_age_secs: Option<i64>,
    pub earlier_than_current_service_start: bool,
    pub total_wait_infinite_hits: usize,
    pub wait_without_valid_ts: usize,
    pub wait_future_skew_hits: usize,
    pub latest_wait_infinite_ts: Option<LocalTimestamp>,
    pub latest_wait_infinite_age_secs: Option<i64>,
    pub wait_earlier_than_service_start: bool,
    pub total_wait_exit_hits: usize,
    pub wait_exit_without_valid_ts: usize,
    pub wait_exit_future_skew_hits: usize,
    pub latest_wait_exit_ts: Option<LocalTimestamp>,
    pub latest_wait_exit_age_secs: Option<i64>,
    pub latest_signal: OsdMonitorLatestSignal,
    pub freshness: OsdLogFreshness,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OsdLogStatus {
    Missing {
        path_display: String,
    },
    Inaccessible {
        path_display: String,
        reason: String,
    },
    Empty {
        path_display: String,
        file_modified: Option<LocalTimestamp>,
    },
    Analyzed(Box<OsdLogAnalysis>),
}

/// 返回本机默认 `MiDeviceService_log.txt` 路径：`%PROGRAMDATA%\MI\MiDeviceService\log\MiDeviceService_log.txt`。
pub(super) fn default_mideviceservice_log_path() -> PathBuf {
    let base = std::env::var_os("PROGRAMDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("MI")
        .join("MiDeviceService")
        .join("log")
        .join("MiDeviceService_log.txt")
}

/// 解析单行开头的常见本地时间戳（支持 `YYYY-MM-DD HH:MM:SS,mmm` / `.mmm` / `/` / `T` 及方括号包裹）。
pub(super) fn parse_line_timestamp(line: &str) -> Option<LocalTimestamp> {
    let trimmed = line
        .trim_start_matches('\u{feff}')
        .trim_start_matches(|c: char| c.is_whitespace() || c == '[' || c == '(');
    let b = trimmed.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let sep1 = b[4];
    let sep2 = b[7];
    if !((sep1 == b'-' && sep2 == b'-') || (sep1 == b'/' && sep2 == b'/')) {
        return None;
    }
    if !(b[10] == b' ' || b[10] == b'T' || b[10] == b't') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let parse_u32 = |slice: &[u8]| -> Option<u32> {
        if !slice.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
    };
    let year = parse_u32(&b[0..4])? as i32;
    let month = parse_u32(&b[5..7])? as u8;
    let day = parse_u32(&b[8..10])? as u8;
    let hour = parse_u32(&b[11..13])? as u8;
    let minute = parse_u32(&b[14..16])? as u8;
    let second = parse_u32(&b[17..19])? as u8;
    LocalTimestamp::new(year, month, day, hour, minute, second)
}

/// 对已读取的日志文本进行纯统计分析（绝不保存或回传原文）。
pub(super) fn analyze_osd_log_text(
    text: &str,
    now_local: LocalTimestamp,
    file_modified: Option<LocalTimestamp>,
    service_start: Option<LocalTimestamp>,
    scanned_tail_only: bool,
    file_size_bytes: u64,
    path_display: String,
) -> OsdLogAnalysis {
    let mut total_lines_scanned = 0usize;
    let mut latest_any_log_ts: Option<LocalTimestamp> = None;
    let mut total_osd_hits = 0usize;
    let mut hits_without_valid_ts = 0usize;
    let mut future_skew_hits = 0usize;
    let mut recent_10m_hits = 0usize;
    let mut recent_1h_hits = 0usize;
    let mut recent_24h_hits = 0usize;
    let mut current_run_osd_hits = 0usize;
    let mut latest_osd_hit_pos: Option<(LocalTimestamp, usize)> = None;
    let mut latest_valid_osd_pos: Option<(LocalTimestamp, usize)> = None;

    let mut total_wait_infinite_hits = 0usize;
    let mut wait_without_valid_ts = 0usize;
    let mut wait_future_skew_hits = 0usize;
    let mut latest_wait_pos: Option<(LocalTimestamp, usize)> = None;
    let mut latest_valid_wait_pos: Option<(LocalTimestamp, usize)> = None;

    let mut total_wait_exit_hits = 0usize;
    let mut wait_exit_without_valid_ts = 0usize;
    let mut wait_exit_future_skew_hits = 0usize;
    let mut latest_wait_exit_pos: Option<(LocalTimestamp, usize)> = None;
    let mut latest_valid_wait_exit_pos: Option<(LocalTimestamp, usize)> = None;

    let svc_start_epoch = service_start.map(LocalTimestamp::to_local_epoch_secs);

    for raw_line in text.lines() {
        total_lines_scanned += 1;
        let line_idx = total_lines_scanned;
        let line_ts = parse_line_timestamp(raw_line);
        if let Some(ts) = line_ts
            && latest_any_log_ts.is_none_or(|prev| ts > prev)
        {
            latest_any_log_ts = Some(ts);
        }

        let lower = raw_line.to_ascii_lowercase();
        if lower.contains(OSD_NOT_RUNNING_NEEDLE) {
            total_osd_hits += 1;
            match line_ts {
                None => {
                    hits_without_valid_ts += 1;
                }
                Some(ts) => {
                    let age = ts.age_secs_relative_to(now_local);
                    if age < -CLOCK_SKEW_FUTURE_SECS {
                        future_skew_hits += 1;
                    } else {
                        if (-MINOR_FUTURE_TOLERANCE_SECS..=RECENT_ACTIVE_SECS).contains(&age) {
                            recent_10m_hits += 1;
                        }
                        if (-MINOR_FUTURE_TOLERANCE_SECS..=RECENT_HOUR_SECS).contains(&age) {
                            recent_1h_hits += 1;
                        }
                        if (-MINOR_FUTURE_TOLERANCE_SECS..=STALE_LOG_SECS).contains(&age) {
                            recent_24h_hits += 1;
                        }
                        let is_current_run =
                            svc_start_epoch.is_none_or(|s| ts.to_local_epoch_secs() >= s);
                        if is_current_run {
                            current_run_osd_hits += 1;
                        }
                        let pos = (ts, line_idx);
                        if latest_valid_osd_pos.is_none_or(|prev| pos > prev) {
                            latest_valid_osd_pos = Some(pos);
                        }
                    }
                    let pos = (ts, line_idx);
                    if latest_osd_hit_pos.is_none_or(|prev| pos > prev) {
                        latest_osd_hit_pos = Some(pos);
                    }
                }
            }
        } else if is_wait_infinite_line(&lower) {
            total_wait_infinite_hits += 1;
            match line_ts {
                None => {
                    wait_without_valid_ts += 1;
                }
                Some(ts) => {
                    let age = ts.age_secs_relative_to(now_local);
                    if age < -CLOCK_SKEW_FUTURE_SECS {
                        wait_future_skew_hits += 1;
                    } else {
                        let pos = (ts, line_idx);
                        if latest_valid_wait_pos.is_none_or(|prev| pos > prev) {
                            latest_valid_wait_pos = Some(pos);
                        }
                    }
                    let pos = (ts, line_idx);
                    if latest_wait_pos.is_none_or(|prev| pos > prev) {
                        latest_wait_pos = Some(pos);
                    }
                }
            }
        } else if is_wait_exit_line(&lower) {
            total_wait_exit_hits += 1;
            match line_ts {
                None => {
                    wait_exit_without_valid_ts += 1;
                }
                Some(ts) => {
                    let age = ts.age_secs_relative_to(now_local);
                    if age < -CLOCK_SKEW_FUTURE_SECS {
                        wait_exit_future_skew_hits += 1;
                    } else {
                        let pos = (ts, line_idx);
                        if latest_valid_wait_exit_pos.is_none_or(|prev| pos > prev) {
                            latest_valid_wait_exit_pos = Some(pos);
                        }
                    }
                    let pos = (ts, line_idx);
                    if latest_wait_exit_pos.is_none_or(|prev| pos > prev) {
                        latest_wait_exit_pos = Some(pos);
                    }
                }
            }
        }
    }

    let latest_osd_hit_ts = latest_osd_hit_pos.map(|(ts, _)| ts);
    let latest_osd_hit_age_secs = latest_osd_hit_ts.map(|ts| ts.age_secs_relative_to(now_local));
    let earlier_than_current_service_start = match (latest_osd_hit_ts, svc_start_epoch) {
        (Some(hit), Some(start)) => hit.to_local_epoch_secs() < start,
        _ => false,
    };

    let latest_wait_infinite_ts = latest_wait_pos.map(|(ts, _)| ts);
    let latest_wait_infinite_age_secs =
        latest_wait_infinite_ts.map(|ts| ts.age_secs_relative_to(now_local));
    let wait_earlier_than_service_start = match (latest_wait_infinite_ts, svc_start_epoch) {
        (Some(w_ts), Some(start)) => w_ts.to_local_epoch_secs() < start,
        _ => false,
    };

    let latest_wait_exit_ts = latest_wait_exit_pos.map(|(ts, _)| ts);
    let latest_wait_exit_age_secs =
        latest_wait_exit_ts.map(|ts| ts.age_secs_relative_to(now_local));

    let has_missing_ts =
        hits_without_valid_ts > 0 || wait_without_valid_ts > 0 || wait_exit_without_valid_ts > 0;
    let has_future_skew =
        future_skew_hits > 0 || wait_future_skew_hits > 0 || wait_exit_future_skew_hits > 0;

    let latest_signal = if total_osd_hits == 0
        && total_wait_infinite_hits == 0
        && total_wait_exit_hits == 0
    {
        OsdMonitorLatestSignal::None
    } else if has_missing_ts
        || (has_future_skew
            && (latest_osd_hit_ts
                .is_some_and(|t| t.age_secs_relative_to(now_local) < -CLOCK_SKEW_FUTURE_SECS)
                || latest_wait_infinite_ts
                    .is_some_and(|t| t.age_secs_relative_to(now_local) < -CLOCK_SKEW_FUTURE_SECS)
                || latest_wait_exit_ts
                    .is_some_and(|t| t.age_secs_relative_to(now_local) < -CLOCK_SKEW_FUTURE_SECS)
                || (latest_valid_osd_pos.is_none()
                    && latest_valid_wait_pos.is_none()
                    && latest_valid_wait_exit_pos.is_none())))
    {
        OsdMonitorLatestSignal::TimestampUncertain
    } else {
        #[derive(Clone, Copy)]
        enum EvKind {
            Wait,
            Exit,
            Missing,
        }
        let mut latest_ev: Option<((LocalTimestamp, usize), EvKind)> = None;
        for (pos_opt, kind) in [
            (latest_valid_wait_pos, EvKind::Wait),
            (latest_valid_wait_exit_pos, EvKind::Exit),
            (latest_valid_osd_pos, EvKind::Missing),
        ] {
            if let Some(pos) = pos_opt
                && latest_ev.is_none_or(|(prev, _)| pos > prev)
            {
                latest_ev = Some((pos, kind));
            }
        }
        match latest_ev {
            Some((w_pos, EvKind::Wait)) => match svc_start_epoch {
                Some(start) if w_pos.0.to_local_epoch_secs() >= start => {
                    OsdMonitorLatestSignal::WaitInfiniteCurrentRun
                }
                // 缺失当前服务启动时间或早于服务启动，均不得视为已核实的本轮等待。
                _ => OsdMonitorLatestSignal::WaitInfiniteHistoricalOrUnverified,
            },
            Some((e_pos, EvKind::Exit)) => match svc_start_epoch {
                Some(start) if e_pos.0.to_local_epoch_secs() >= start => {
                    OsdMonitorLatestSignal::MonitorExitedCurrentRun
                }
                None if e_pos.0.age_secs_relative_to(now_local) <= STALE_LOG_SECS => {
                    OsdMonitorLatestSignal::MonitorExitedCurrentRun
                }
                _ => OsdMonitorLatestSignal::WaitInfiniteHistoricalOrUnverified,
            },
            Some((o_pos, EvKind::Missing)) => {
                let age = o_pos.0.age_secs_relative_to(now_local);
                let before_svc = svc_start_epoch.is_some_and(|s| o_pos.0.to_local_epoch_secs() < s);
                if before_svc || age > STALE_LOG_SECS {
                    OsdMonitorLatestSignal::MissingHistorical
                } else {
                    OsdMonitorLatestSignal::MissingCurrentRun
                }
            }
            None => OsdMonitorLatestSignal::TimestampUncertain,
        }
    };

    let freshness = if total_osd_hits > 0 {
        match (latest_osd_hit_ts, latest_osd_hit_age_secs) {
            (None, _) => OsdLogFreshness::TimestampUncertain,
            (Some(_), Some(age)) if age < -CLOCK_SKEW_FUTURE_SECS => {
                OsdLogFreshness::TimestampUncertain
            }
            (Some(_), Some(age)) if earlier_than_current_service_start || age > STALE_LOG_SECS => {
                OsdLogFreshness::StaleOldLog
            }
            (Some(_), Some(age)) if age <= RECENT_ACTIVE_SECS => OsdLogFreshness::ActiveRecent,
            (Some(_), Some(_)) => OsdLogFreshness::RecentSilent,
            (Some(_), None) => OsdLogFreshness::TimestampUncertain,
        }
    } else if wait_without_valid_ts > 0
        || wait_future_skew_hits > 0
        || wait_exit_without_valid_ts > 0
        || wait_exit_future_skew_hits > 0
    {
        OsdLogFreshness::TimestampUncertain
    } else {
        let ref_ts = latest_any_log_ts.or(file_modified);
        match ref_ts {
            Some(ts) => {
                let age = ts.age_secs_relative_to(now_local);
                let older_than_svc =
                    svc_start_epoch.is_some_and(|start| ts.to_local_epoch_secs() < start);
                if age < -CLOCK_SKEW_FUTURE_SECS {
                    OsdLogFreshness::TimestampUncertain
                } else if age > STALE_LOG_SECS || older_than_svc {
                    OsdLogFreshness::StaleOldLog
                } else {
                    OsdLogFreshness::NoHitsFreshLog
                }
            }
            None => OsdLogFreshness::TimestampUncertain,
        }
    };

    OsdLogAnalysis {
        path_display,
        file_size_bytes,
        scanned_tail_only,
        file_modified,
        latest_any_log_ts,
        total_lines_scanned,
        total_osd_hits,
        hits_without_valid_ts,
        future_skew_hits,
        recent_10m_hits,
        recent_1h_hits,
        recent_24h_hits,
        current_run_osd_hits,
        latest_osd_hit_ts,
        latest_osd_hit_age_secs,
        earlier_than_current_service_start,
        total_wait_infinite_hits,
        wait_without_valid_ts,
        wait_future_skew_hits,
        latest_wait_infinite_ts,
        latest_wait_infinite_age_secs,
        wait_earlier_than_service_start,
        total_wait_exit_hits,
        wait_exit_without_valid_ts,
        wait_exit_future_skew_hits,
        latest_wait_exit_ts,
        latest_wait_exit_age_secs,
        latest_signal,
        freshness,
    }
}

fn decode_log_bytes(raw: &[u8]) -> String {
    let decode = match raw {
        [0xFF, 0xFE, ..] => u16::from_le_bytes,
        [0xFE, 0xFF, ..] => u16::from_be_bytes,
        _ => return String::from_utf8_lossy(raw).into_owned(),
    };
    let (units, _) = raw[2..].as_chunks::<2>();
    String::from_utf16_lossy(&units.iter().copied().map(decode).collect::<Vec<_>>())
}

/// 只读检查磁盘上的 `MiDeviceService_log.txt`（支持自定义路径与时间转换器以便测试）。
pub(super) fn inspect_osd_log_file<F>(
    path: &Path,
    path_display: String,
    now_local: LocalTimestamp,
    service_start: Option<LocalTimestamp>,
    filetime_converter: F,
) -> OsdLogStatus
where
    F: Fn(u64) -> Option<LocalTimestamp>,
{
    if let Err(err) = backup::ensure_no_reparse_point(path) {
        return OsdLogStatus::Inaccessible {
            path_display,
            reason: format!("路径存在符号链接或重解析点，已安全拒绝读取（{err}）"),
        };
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return OsdLogStatus::Missing { path_display };
        }
        Err(e) => {
            return OsdLogStatus::Inaccessible {
                path_display,
                reason: classify_io_error(&e),
            };
        }
    };

    if !meta.is_file() {
        return OsdLogStatus::Inaccessible {
            path_display,
            reason: "目标路径不是普通文件".to_string(),
        };
    }

    #[cfg(windows)]
    let file_modified = {
        use std::os::windows::fs::MetadataExt;
        filetime_converter(meta.last_write_time())
    };
    #[cfg(not(windows))]
    let file_modified = {
        let _ = filetime_converter;
        None
    };

    let file_size = meta.len();
    if file_size == 0 {
        return OsdLogStatus::Empty {
            path_display,
            file_modified,
        };
    }

    let mut file = match open_read_shared(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return OsdLogStatus::Missing { path_display };
        }
        Err(e) => {
            return OsdLogStatus::Inaccessible {
                path_display,
                reason: classify_io_error(&e),
            };
        }
    };

    let mut scanned_tail_only = false;
    if file_size > MAX_LOG_SCAN_BYTES {
        scanned_tail_only = true;
        if let Err(e) = file.seek(SeekFrom::Start(file_size - MAX_LOG_SCAN_BYTES)) {
            return OsdLogStatus::Inaccessible {
                path_display,
                reason: format!("定位日志末尾窗口失败（{}）", classify_io_error(&e)),
            };
        }
    }

    let mut buf = Vec::with_capacity(file_size.min(MAX_LOG_SCAN_BYTES) as usize);
    let mut limited = file.take(MAX_LOG_SCAN_BYTES + 1);
    if let Err(e) = limited.read_to_end(&mut buf) {
        return OsdLogStatus::Inaccessible {
            path_display,
            reason: format!("读取日志失败（{}）", classify_io_error(&e)),
        };
    }

    let decoded = decode_log_bytes(&buf);
    let slice = if scanned_tail_only {
        // 丢弃从文件中间截断出来的首行碎片，避免误判残缺时间戳。
        match decoded.find('\n') {
            Some(idx) => &decoded[idx + 1..],
            None => decoded.as_str(),
        }
    } else {
        decoded.as_str()
    };

    OsdLogStatus::Analyzed(Box::new(analyze_osd_log_text(
        slice,
        now_local,
        file_modified,
        service_start,
        scanned_tail_only,
        file_size,
        path_display,
    )))
}

#[cfg(windows)]
fn open_read_shared(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE，避免与正在写入的 MiDeviceService 冲突。
    fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2 | 4)
        .open(path)
}

#[cfg(not(windows))]
fn open_read_shared(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

fn classify_io_error(err: &std::io::Error) -> String {
    match err.kind() {
        ErrorKind::PermissionDenied => "权限不足（拒绝访问）".to_string(),
        ErrorKind::NotFound => "文件不存在".to_string(),
        _ => match err.raw_os_error() {
            Some(5) => "权限不足（Win32 ERROR_ACCESS_DENIED）".to_string(),
            Some(32) => "文件被占用（Win32 ERROR_SHARING_VIOLATION）".to_string(),
            Some(code) => format!("读取失败（系统错误码 {code}）"),
            None => format!("读取失败（{}）", err.kind()),
        },
    }
}
