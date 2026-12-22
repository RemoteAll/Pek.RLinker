//! Radar 端口预测（对齐 linker `RadarTransfer` 的纯逻辑部分）。
//!
//! 通过 STUN 持续探测本机公网端口序列，识别 NAT 端口分配模式并预测对端端口，
//! 是对称 NAT 场景下提升打洞成功率的关键补偿手段。

use std::collections::HashSet;
use std::net::IpAddr;

const MINIMUM_SAMPLES_FOR_ADDRESS_SWITCH: usize = 3;
const STEP_MODEL_MAX_ABSOLUTE_STEP: i32 = 4096;
const CLUSTERED_CIRCULAR_SPAN_THRESHOLD: i32 = 2048;
const WEAK_STEP_PREVIEW_COUNT: usize = 24;
const MEDIUM_STEP_PREVIEW_COUNT: usize = 32;
const STRONG_STEP_PREVIEW_COUNT: usize = 48;

/// 一次公网端口观测样本。
#[derive(Debug, Clone)]
pub struct PublicEndpointSample {
    pub address: IpAddr,
    pub port: u16,
    pub source: String,
    pub timestamp: u64,
}

/// NAT 端口分配模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortPattern {
    Unknown = 0,
    Stable = 1,
    Incremental = 2,
    Decremental = 3,
    FixedStep = 4,
    Clustered = 5,
    RandomLike = 6,
}

/// 端口预测报告。
#[derive(Debug, Clone)]
pub struct PortPredictionReport {
    pub pattern: PortPattern,
    pub sample_count: usize,
    pub last_public_address: Option<IpAddr>,
    pub last_public_port: Option<u16>,
    pub estimated_step: i32,
    pub confidence: f64,
    pub observed_ports: Vec<u16>,
}

impl PortPredictionReport {
    pub fn empty() -> Self {
        Self {
            pattern: PortPattern::Unknown,
            sample_count: 0,
            last_public_address: None,
            last_public_port: None,
            estimated_step: 0,
            confidence: 0.0,
            observed_ports: Vec::new(),
        }
    }
}

/// Radar 参数（默认值与 linker 一致）。
#[derive(Debug, Clone)]
pub struct RadarOptions {
    pub max_samples: usize,
    pub target_sample_count: usize,
    pub max_prediction_count: usize,
    pub near_port_radius: i32,
    pub segment_port_radius: i32,
    pub hot_segment_count: usize,
    pub distributed_port_min: i32,
    pub distributed_port_max: i32,
    pub distributed_stride: i32,
}

impl Default for RadarOptions {
    fn default() -> Self {
        Self {
            max_samples: 64,
            target_sample_count: 10,
            max_prediction_count: 1024,
            near_port_radius: 128,
            segment_port_radius: 64,
            hot_segment_count: 6,
            distributed_port_min: 10000,
            distributed_port_max: 60000,
            distributed_stride: 251,
        }
    }
}

struct PortCandidateSet {
    max_count: usize,
    ports: Vec<u16>,
    seen: HashSet<u16>,
}

impl PortCandidateSet {
    fn new(max_count: usize) -> Self {
        Self {
            max_count,
            ports: Vec::with_capacity(max_count.min(1024)),
            seen: HashSet::new(),
        }
    }
    fn is_full(&self) -> bool {
        self.ports.len() >= self.max_count
    }
    fn add(&mut self, port: i32) {
        if self.is_full() || !(1..=65535).contains(&port) {
            return;
        }
        let p = port as u16;
        if self.seen.insert(p) {
            self.ports.push(p);
        }
    }
    fn into_vec(self) -> Vec<u16> {
        self.ports
    }
}

/// Radar 分析器（纯计算，无定时器/网络）。
pub struct RadarAnalyzer {
    options: RadarOptions,
    samples: Vec<PublicEndpointSample>,
    current_report: PortPredictionReport,
}

impl RadarAnalyzer {
    pub fn new(options: RadarOptions) -> Self {
        Self {
            options,
            samples: Vec::new(),
            current_report: PortPredictionReport::empty(),
        }
    }

    pub fn report(&self) -> &PortPredictionReport {
        &self.current_report
    }

    pub fn samples(&self) -> &[PublicEndpointSample] {
        &self.samples
    }

    /// 批量导入样本（覆盖已有），重新分析并返回报告。
    pub fn import_samples(
        &mut self,
        samples: impl IntoIterator<Item = PublicEndpointSample>,
    ) -> PortPredictionReport {
        self.samples.clear();
        self.samples.extend(samples);
        self.trim_samples();
        let report = analyze(&self.samples, Some(&self.current_report));
        self.current_report = report.clone();
        report
    }

    /// 追加一个样本并重新分析。
    pub fn add_sample(&mut self, sample: PublicEndpointSample) -> PortPredictionReport {
        self.samples.push(sample);
        self.trim_samples();
        let report = analyze(&self.samples, Some(&self.current_report));
        self.current_report = report.clone();
        report
    }

    fn trim_samples(&mut self) {
        while self.samples.len() > self.options.max_samples {
            self.samples.remove(0);
        }
    }

    /// 预测对端端口（去重，最多 `max_count`，上限 `max_prediction_count`）。
    pub fn predict(&self, current_public_port: u16, max_count: usize) -> Vec<u16> {
        if max_count == 0 || !(1..=65535).contains(&(current_public_port as i32)) {
            return Vec::new();
        }
        let max_count = max_count.min(self.options.max_prediction_count);
        let mut candidates = PortCandidateSet::new(max_count);
        let current = current_public_port as i32;
        let prediction_samples = select_prediction_samples(&self.samples, &self.current_report);
        let report = &self.current_report;

        match report.pattern {
            PortPattern::Stable => {
                add_ring(&mut candidates, current, self.options.near_port_radius);
            }
            PortPattern::Incremental
            | PortPattern::Decremental
            | PortPattern::FixedStep => {
                add_step_predictions(
                    &mut candidates,
                    current,
                    report.estimated_step,
                    report.confidence,
                );
            }
            PortPattern::Clustered => {
                add_ring(&mut candidates, current, self.options.near_port_radius);
                add_hot_segments(
                    &mut candidates,
                    &prediction_samples,
                    self.options.segment_port_radius,
                    self.options.hot_segment_count,
                );
            }
            PortPattern::RandomLike => {
                add_ring(&mut candidates, current, 32.min(self.options.near_port_radius));
                add_hot_segments(
                    &mut candidates,
                    &prediction_samples,
                    8.min(self.options.segment_port_radius),
                    self.options.hot_segment_count,
                );
                add_distributed_candidates(&mut candidates, current, &self.options);
            }
            PortPattern::Unknown => {
                add_ring(&mut candidates, current, self.options.near_port_radius);
                add_hot_segments(
                    &mut candidates,
                    &prediction_samples,
                    self.options.segment_port_radius,
                    self.options.hot_segment_count,
                );
            }
        }
        candidates.into_vec()
    }
}

// ---------- 分析 ----------

fn analyze(
    samples: &[PublicEndpointSample],
    fallback: Option<&PortPredictionReport>,
) -> PortPredictionReport {
    if samples.is_empty() {
        return PortPredictionReport::empty();
    }

    if let Some(fb) = fallback {
        if fb.sample_count > 0 {
            if let Some(fb_addr) = fb.last_public_address {
                let latest = samples.last().unwrap().address;
                if fb_addr != latest {
                    let latest_count = samples.iter().filter(|s| s.address == latest).count();
                    if latest_count < MINIMUM_SAMPLES_FOR_ADDRESS_SWITCH {
                        return fb.clone();
                    }
                }
            }
        }
    }

    let analysis = select_analysis_samples(samples, fallback);
    let ports: Vec<i32> = analysis.iter().map(|s| s.port as i32).collect();
    let mut distinct_ports = ports.clone();
    distinct_ports.sort_unstable();
    distinct_ports.dedup();
    let last = analysis.last().unwrap();
    let distinct_source_count = count_distinct_sources(&analysis);

    if ports.len() < 3 {
        return create_report(
            PortPattern::Unknown,
            0,
            0.2,
            &ports,
            last,
            distinct_source_count,
        );
    }
    if distinct_ports.len() == 1 {
        return create_report(
            PortPattern::Stable,
            0,
            1.0,
            &ports,
            last,
            distinct_source_count,
        );
    }

    let mut deltas: Vec<i32> = Vec::with_capacity(ports.len() - 1);
    for i in 1..ports.len() {
        deltas.push(normalize_port_delta(ports[i] - ports[i - 1]));
    }
    let non_zero: Vec<i32> = deltas.into_iter().filter(|d| *d != 0).collect();
    if non_zero.is_empty() {
        return create_report(
            PortPattern::Stable,
            0,
            0.95,
            &ports,
            last,
            distinct_source_count,
        );
    }

    let estimated_step = estimate_dominant_step(&non_zero);
    let same_step_count = non_zero
        .iter()
        .filter(|d| (**d - estimated_step).abs() <= 1)
        .count();
    let same_direction_count = non_zero
        .iter()
        .filter(|d| sign(**d) == sign(estimated_step))
        .count();
    let same_step_ratio = same_step_count as f64 / non_zero.len() as f64;
    let same_dir_ratio = same_direction_count as f64 / non_zero.len() as f64;
    let port_range = get_smallest_circular_port_range(&distinct_ports);

    if same_step_ratio >= 0.75 && estimated_step.abs() <= STEP_MODEL_MAX_ABSOLUTE_STEP {
        let pattern = match estimated_step {
            1 => PortPattern::Incremental,
            -1 => PortPattern::Decremental,
            x if x > 0 => PortPattern::FixedStep,
            x if x < 0 => PortPattern::FixedStep,
            _ => PortPattern::Unknown,
        };
        return create_report(
            pattern,
            estimated_step,
            (0.55 + same_step_ratio * 0.4).min(0.95),
            &ports,
            last,
            distinct_source_count,
        );
    }

    if same_dir_ratio >= 0.75 && estimated_step.abs() <= STEP_MODEL_MAX_ABSOLUTE_STEP {
        let pattern = if estimated_step > 0 {
            PortPattern::Incremental
        } else {
            PortPattern::Decremental
        };
        return create_report(
            pattern,
            estimated_step,
            (0.35 + same_dir_ratio * 0.4).min(0.8),
            &ports,
            last,
            distinct_source_count,
        );
    }

    if port_range <= CLUSTERED_CIRCULAR_SPAN_THRESHOLD
        || distinct_ports.len() <= (ports.len() / 2).max(3)
    {
        return create_report(
            PortPattern::Clustered,
            estimated_step,
            0.45,
            &ports,
            last,
            distinct_source_count,
        );
    }

    create_report(
        PortPattern::RandomLike,
        estimated_step,
        0.15,
        &ports,
        last,
        distinct_source_count,
    )
}

fn select_analysis_samples(
    samples: &[PublicEndpointSample],
    fallback: Option<&PortPredictionReport>,
) -> Vec<PublicEndpointSample> {
    let latest = samples.last().unwrap().address;
    let latest_samples: Vec<PublicEndpointSample> = samples
        .iter()
        .filter(|s| s.address == latest)
        .cloned()
        .collect();
    let has_fallback = fallback.map(|f| f.sample_count > 0).unwrap_or(false);
    if latest_samples.len() >= 3 || !has_fallback {
        return latest_samples;
    }
    if let Some(fb) = fallback {
        if let Some(fb_addr) = fb.last_public_address {
            let fb_samples: Vec<PublicEndpointSample> = samples
                .iter()
                .filter(|s| s.address == fb_addr)
                .cloned()
                .collect();
            if !fb_samples.is_empty() {
                return fb_samples;
            }
        }
    }
    latest_samples
}

fn select_prediction_samples(
    samples: &[PublicEndpointSample],
    report: &PortPredictionReport,
) -> Vec<PublicEndpointSample> {
    if samples.is_empty() {
        return Vec::new();
    }
    let Some(addr) = report.last_public_address else {
        return samples.to_vec();
    };
    let filtered: Vec<PublicEndpointSample> = samples
        .iter()
        .filter(|s| s.address == addr)
        .cloned()
        .collect();
    if filtered.is_empty() {
        samples.to_vec()
    } else {
        filtered
    }
}

fn add_step_predictions(
    candidates: &mut PortCandidateSet,
    current_public_port: i32,
    estimated_step: i32,
    confidence: f64,
) {
    let step = if estimated_step == 0 { 1 } else { estimated_step };
    let preview_count = get_step_preview_count(confidence);
    for multiplier in 1..=preview_count {
        if candidates.is_full() {
            break;
        }
        candidates.add(wrap_port(current_public_port + step * multiplier as i32));
    }
}

fn add_hot_segments(
    candidates: &mut PortCandidateSet,
    samples: &[PublicEndpointSample],
    radius: i32,
    hot_segment_count: usize,
) {
    let mut taken: Vec<i32> = Vec::new();
    let mut seen: HashSet<i32> = HashSet::new();
    for s in samples.iter().rev() {
        let p = s.port as i32;
        if seen.insert(p) {
            taken.push(p);
            if taken.len() >= hot_segment_count {
                break;
            }
        }
    }
    for port in taken {
        add_ring(candidates, port, radius);
        if candidates.is_full() {
            return;
        }
    }
}

fn add_distributed_candidates(
    candidates: &mut PortCandidateSet,
    current_public_port: i32,
    options: &RadarOptions,
) {
    let min = options.distributed_port_min.clamp(1, 65535);
    let max = options.distributed_port_max.clamp(min, 65535);
    let width = max - min + 1;
    let stride = normalize_distributed_stride(options.distributed_stride, width);
    let seed = (current_public_port as u32)
        .wrapping_mul(1103515245)
        .wrapping_add(12345);
    let mut offset = (seed % width as u32) as i32;
    for _ in 0..width {
        if candidates.is_full() {
            break;
        }
        candidates.add(min + offset);
        offset = (offset + stride) % width;
    }
}

fn add_ring(candidates: &mut PortCandidateSet, center_port: i32, radius: i32) {
    candidates.add(center_port);
    for offset in 1..=radius {
        if candidates.is_full() {
            break;
        }
        candidates.add(wrap_port(center_port + offset));
        candidates.add(wrap_port(center_port - offset));
    }
}

fn normalize_port_delta(delta: i32) -> i32 {
    const PORT_COUNT: i32 = 65535;
    if delta > PORT_COUNT / 2 {
        delta - PORT_COUNT
    } else if delta < -PORT_COUNT / 2 {
        delta + PORT_COUNT
    } else {
        delta
    }
}

fn get_smallest_circular_port_range(ports: &[i32]) -> i32 {
    if ports.len() <= 1 {
        return 0;
    }
    const PORT_COUNT: i32 = 65535;
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    let mut largest_gap = sorted[0] + PORT_COUNT - sorted[sorted.len() - 1];
    for i in 1..sorted.len() {
        largest_gap = largest_gap.max(sorted[i] - sorted[i - 1]);
    }
    PORT_COUNT - largest_gap
}

fn normalize_distributed_stride(configured_stride: i32, width: i32) -> i32 {
    if width <= 1 {
        return 1;
    }
    let mut stride = ((configured_stride.abs() as i64) % width as i64) as i32;
    if stride == 0 {
        stride = 1;
    }
    while gcd(stride, width) != 1 {
        stride += 1;
        if stride >= width {
            stride = 1;
        }
    }
    stride
}

fn gcd(mut left: i32, mut right: i32) -> i32 {
    while right != 0 {
        let remainder = left % right;
        left = right;
        right = remainder;
    }
    left.abs()
}

fn count_distinct_sources(samples: &[PublicEndpointSample]) -> usize {
    let mut set: HashSet<String> = HashSet::new();
    for s in samples {
        let src = s.source.trim();
        if !src.is_empty() {
            set.insert(src.to_lowercase());
        }
    }
    set.len()
}

fn estimate_dominant_step(values: &[i32]) -> i32 {
    if values.is_empty() {
        return 0;
    }
    // 按首次出现顺序计数（确定性）
    let mut counts: Vec<(i32, usize)> = Vec::new();
    for &v in values {
        if let Some(entry) = counts.iter_mut().find(|(k, _)| *k == v) {
            entry.1 += 1;
        } else {
            counts.push((v, 1));
        }
    }
    let mut best_step = values[0];
    let mut best_count = 0usize;
    for (step, count) in counts {
        if count > best_count || (count == best_count && is_better_step_candidate(step, best_step)) {
            best_step = step;
            best_count = count;
        }
    }
    best_step
}

fn is_better_step_candidate(candidate: i32, current: i32) -> bool {
    let candidate_abs = candidate.abs();
    let current_abs = current.abs();
    if candidate_abs != current_abs {
        return candidate_abs < current_abs;
    }
    candidate > current
}

fn create_report(
    pattern: PortPattern,
    estimated_step: i32,
    confidence: f64,
    ports: &[i32],
    last: &PublicEndpointSample,
    distinct_source_count: usize,
) -> PortPredictionReport {
    PortPredictionReport {
        pattern,
        sample_count: ports.len(),
        last_public_address: Some(last.address),
        last_public_port: Some(last.port),
        estimated_step,
        confidence: apply_source_diversity_penalty(confidence, distinct_source_count, ports.len()),
        observed_ports: ports.iter().map(|p| *p as u16).collect(),
    }
}

fn apply_source_diversity_penalty(
    confidence: f64,
    distinct_source_count: usize,
    sample_count: usize,
) -> f64 {
    let confidence = confidence.clamp(0.0, 1.0);
    if sample_count < 3 {
        return confidence.min(0.35);
    }
    match distinct_source_count {
        0 | 1 => (confidence * 0.75).min(0.72),
        2 => (confidence * 0.9).min(0.88),
        _ => confidence,
    }
}

fn get_step_preview_count(confidence: f64) -> usize {
    if confidence >= 0.85 {
        STRONG_STEP_PREVIEW_COUNT
    } else if confidence >= 0.65 {
        MEDIUM_STEP_PREVIEW_COUNT
    } else {
        WEAK_STEP_PREVIEW_COUNT
    }
}

fn wrap_port(port: i32) -> i32 {
    const MIN_PORT: i32 = 1;
    const MAX_PORT: i32 = 65535;
    const PORT_COUNT: i32 = MAX_PORT - MIN_PORT + 1;
    let mut normalized = (port - MIN_PORT) % PORT_COUNT;
    if normalized < 0 {
        normalized += PORT_COUNT;
    }
    normalized + MIN_PORT
}

fn sign(v: i32) -> i32 {
    v.signum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample(port: u16) -> PublicEndpointSample {
        PublicEndpointSample {
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            port,
            source: "stun".to_string(),
            timestamp: 0,
        }
    }

    #[test]
    fn stable_pattern() {
        let mut r = RadarAnalyzer::new(RadarOptions::default());
        for p in [40000u16, 40000, 40000, 40000] {
            r.add_sample(sample(p));
        }
        let rep = r.report();
        assert_eq!(rep.pattern, PortPattern::Stable);
        let pred = r.predict(40000, 16);
        assert!(pred.contains(&40000));
        assert!(pred.contains(&40001));
        assert!(pred.contains(&39999));
    }

    #[test]
    fn incremental_pattern() {
        let mut r = RadarAnalyzer::new(RadarOptions::default());
        for p in [40000u16, 40001, 40002, 40003, 40004] {
            r.add_sample(sample(p));
        }
        let rep = r.report();
        assert_eq!(rep.pattern, PortPattern::Incremental);
        assert_eq!(rep.estimated_step, 1);
        let pred = r.predict(40004, 8);
        // 递增模型：应预测 40005, 40006 ...
        assert_eq!(pred.first().copied(), Some(40005));
    }

    #[test]
    fn fixed_step_pattern() {
        let mut r = RadarAnalyzer::new(RadarOptions::default());
        for p in [40000u16, 40010, 40020, 40030] {
            r.add_sample(sample(p));
        }
        let rep = r.report();
        assert_eq!(rep.pattern, PortPattern::FixedStep);
        assert_eq!(rep.estimated_step, 10);
        let pred = r.predict(40030, 4);
        assert_eq!(pred[0], 40040);
        assert_eq!(pred[1], 40050);
    }

    #[test]
    fn wrap_port_bounds() {
        assert_eq!(wrap_port(0), 65535);
        assert_eq!(wrap_port(65536), 1);
        assert_eq!(wrap_port(1), 1);
    }
}
