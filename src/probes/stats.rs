/// Latency samples (ms) + sent count -> loss, min/avg/max/median, jitter.
#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub sent: usize,
    pub rtts: Vec<f64>,
}

impl Stats {
    pub fn ok(&mut self, ms: f64) {
        self.sent += 1;
        self.rtts.push(ms);
    }
    pub fn fail(&mut self) {
        self.sent += 1;
    }
    pub fn received(&self) -> usize {
        self.rtts.len()
    }
    pub fn loss_pct(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        100.0 * (self.sent - self.received()) as f64 / self.sent as f64
    }
    pub fn min(&self) -> Option<f64> {
        self.rtts.iter().copied().reduce(f64::min)
    }
    pub fn max(&self) -> Option<f64> {
        self.rtts.iter().copied().reduce(f64::max)
    }
    pub fn avg(&self) -> Option<f64> {
        (!self.rtts.is_empty()).then(|| self.rtts.iter().sum::<f64>() / self.rtts.len() as f64)
    }
    pub fn median(&self) -> Option<f64> {
        if self.rtts.is_empty() {
            return None;
        }
        let mut v = self.rtts.clone();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let m = v.len() / 2;
        Some(if v.len() % 2 == 0 { (v[m - 1] + v[m]) / 2.0 } else { v[m] })
    }
    /// Mean absolute difference between consecutive samples (RFC 3550 style).
    pub fn jitter(&self) -> Option<f64> {
        if self.rtts.len() < 2 {
            return None;
        }
        let s: f64 = self.rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        Some(s / (self.rtts.len() - 1) as f64)
    }

    pub fn summary(&self) -> String {
        let f = |v: Option<f64>| v.map(|x| format!("{x:.1}")).unwrap_or_else(|| "-".into());
        format!(
            "sent {}, ok {}, loss {:.1}% | min/avg/max/med {}/{}/{}/{} ms | jitter {} ms",
            self.sent,
            self.received(),
            self.loss_pct(),
            f(self.min()),
            f(self.avg()),
            f(self.max()),
            f(self.median()),
            f(self.jitter())
        )
    }
}
