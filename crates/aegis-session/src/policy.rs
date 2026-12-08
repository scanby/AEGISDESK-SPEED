#![forbid(unsafe_code)]
//! Políticas granulares por sesión y elevación just-in-time (Zero Trust).

use std::time::{Duration, Instant};

pub const VIEW_SCREEN: u16 = 1 << 0;
pub const INJECT_INPUT: u16 = 1 << 1;
pub const FILE_READ: u16 = 1 << 2;
pub const FILE_WRITE: u16 = 1 << 3;
pub const CLIPBOARD: u16 = 1 << 4;
pub const ELEVATE: u16 = 1 << 5;
pub const CHAT: u16 = 1 << 6;
pub const ALL_BASE: u16 = VIEW_SCREEN | INJECT_INPUT | FILE_READ | FILE_WRITE | CLIPBOARD | CHAT;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    permissions: u16,
    expires_at: Instant,
    elevated_until: Option<Instant>,
}

impl Policy {
    pub fn new(permissions: u16, valid_for: Duration, now: Instant) -> Self {
        Self {
            permissions,
            expires_at: now + valid_for,
            elevated_until: None,
        }
    }

    pub fn permissions(&self) -> u16 {
        self.permissions
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    /// `ELEVATE` solo se concede tras aprobación explícita y caduca sola.
    pub fn can(&self, flag: u16, now: Instant) -> bool {
        if self.is_expired(now) {
            return false;
        }
        if flag == ELEVATE {
            return self.elevated_until.is_some_and(|until| now < until);
        }
        self.permissions & flag != 0
    }

    pub fn grant_elevation(&mut self, duration: Duration, now: Instant) {
        self.elevated_until = Some(now + duration);
    }

    pub fn revoke_elevation(&mut self) {
        self.elevated_until = None;
    }

    pub fn elevated_until(&self) -> Option<Instant> {
        self.elevated_until
    }

    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.expires_at.checked_duration_since(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_permissions_are_enforced() {
        let now = Instant::now();
        let policy = Policy::new(VIEW_SCREEN | CHAT, Duration::from_secs(60), now);
        assert!(policy.can(VIEW_SCREEN, now));
        assert!(policy.can(CHAT, now));
        assert!(!policy.can(INJECT_INPUT, now));
        assert!(!policy.can(ELEVATE, now));
    }

    #[test]
    fn policy_expires() {
        let now = Instant::now();
        let policy = Policy::new(VIEW_SCREEN, Duration::from_secs(10), now);
        assert!(policy.can(VIEW_SCREEN, now + Duration::from_secs(9)));
        assert!(!policy.can(VIEW_SCREEN, now + Duration::from_secs(11)));
        assert!(policy.is_expired(now + Duration::from_secs(11)));
    }

    #[test]
    fn elevation_requires_grant_and_auto_expires() {
        let now = Instant::now();
        let mut policy = Policy::new(VIEW_SCREEN, Duration::from_secs(600), now);
        assert!(!policy.can(ELEVATE, now));

        policy.grant_elevation(Duration::from_secs(30), now);
        assert!(policy.can(ELEVATE, now + Duration::from_secs(10)));
        assert!(!policy.can(ELEVATE, now + Duration::from_secs(31)));

        policy.revoke_elevation();
        assert!(!policy.can(ELEVATE, now + Duration::from_secs(1)));
    }
}
