//! Thread-local, lock-free conversation router attributing inbound user
//! messages back to the exact outbound tenant context on shared agents.

use std::collections::VecDeque;

use crate::callback_dispatcher::WebhookTarget;
use crate::routing::U64Map;

/// Maximum number of recent outbound contexts retained per MSISDN hash.
pub const MAX_HISTORY_PER_MSISDN: usize = 10;

/// Maximum number of distinct MSISDN hashes tracked per worker thread by default.
pub const MAX_TRACKED_NUMBERS: usize = 50_000;

/// Metadata captured when an outbound message is dispatched to a subscriber.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundContext {
    pub msg_id: String,
    pub account_id: String,
    pub agent_id: String,
    pub campaign_id: String,
    pub ext_id: Option<String>,
    pub webhook: Option<WebhookTarget>,
    pub sent_at_ms: u64,
}

/// Bounded, single-threaded conversation ownership table keyed by `xxh3_64(msisdn)`.
pub struct ConversationRouter {
    entries: U64Map<VecDeque<OutboundContext>>,
    order: VecDeque<u64>,
    max_numbers: usize,
    max_per_msisdn: usize,
}

impl Default for ConversationRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl ConversationRouter {
    /// Creates a router using [`MAX_TRACKED_NUMBERS`] and [`MAX_HISTORY_PER_MSISDN`].
    pub fn new() -> Self {
        Self::with_limits(MAX_TRACKED_NUMBERS, MAX_HISTORY_PER_MSISDN)
    }

    /// Creates a router with explicit memory bounds.
    pub fn with_limits(max_numbers: usize, max_per_msisdn: usize) -> Self {
        Self {
            entries: U64Map::default(),
            order: VecDeque::new(),
            max_numbers,
            max_per_msisdn,
        }
    }

    /// Returns the number of distinct MSISDN hashes currently tracked.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no outbound contexts are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records an outbound message context for `msisdn_hash`.
    ///
    /// Evicts the oldest tracked MSISDN hash when inserting a new key at
    /// `max_numbers`, and trims per-number history to `max_per_msisdn`.
    pub fn record_outbound(&mut self, msisdn_hash: u64, ctx: OutboundContext) {
        if self.max_numbers == 0 || self.max_per_msisdn == 0 {
            return;
        }

        if let Some(history) = self.entries.get_mut(&msisdn_hash) {
            if history.len() >= self.max_per_msisdn {
                history.pop_front();
            }
            history.push_back(ctx);
            return;
        }

        while self.entries.len() >= self.max_numbers {
            if let Some(evicted_key) = self.order.pop_front() {
                self.entries.remove(&evicted_key);
            } else {
                break;
            }
        }

        // Start with capacity 1 instead of eager max_per_msisdn to prevent multi-hundred-MB
        // preallocation when tracking tens of thousands of single-touch recipients.
        let mut history = VecDeque::with_capacity(1);
        history.push_back(ctx);
        self.entries.insert(msisdn_hash, history);
        self.order.push_back(msisdn_hash);
    }

    /// Resolves the most appropriate outbound owner for an inbound event.
    ///
    /// When `agent_gw_id` is `Some(gw)`:
    /// 1. Matching `agent_id == gw` AND `webhook.is_some()`.
    /// 2. Matching `agent_id == gw`.
    /// Never leaks inbound replies to a different agent/tenant when `agent_gw_id` is specified.
    ///
    /// When `agent_gw_id` is `None`:
    /// 3. Most recent entry with `webhook.is_some()`.
    /// 4. Most recent entry overall.
    pub fn resolve_inbound_owner(
        &self,
        msisdn_hash: u64,
        agent_gw_id: Option<&str>,
    ) -> Option<&OutboundContext> {
        let history = self.entries.get(&msisdn_hash)?;
        if history.is_empty() {
            return None;
        }

        if let Some(gw) = agent_gw_id {
            if let Some(ctx) = history
                .iter()
                .rev()
                .find(|ctx| ctx.agent_id == gw && ctx.webhook.is_some())
            {
                return Some(ctx);
            }
            return history.iter().rev().find(|ctx| ctx.agent_id == gw);
        }

        if let Some(ctx) = history.iter().rev().find(|ctx| ctx.webhook.is_some()) {
            return Some(ctx);
        }

        history.back()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use xxhash_rust::xxh3::xxh3_64;

    fn make_ctx(msg_id: &str, account: &str, agent: &str, webhook_url: Option<&str>, ts: u64) -> OutboundContext {
        OutboundContext {
            msg_id: msg_id.to_string(),
            account_id: account.to_string(),
            agent_id: agent.to_string(),
            campaign_id: format!("camp-{account}"),
            ext_id: Some(format!("ext-{msg_id}")),
            webhook: webhook_url.map(|url| WebhookTarget {
                url: url.to_string(),
                headers: HashMap::new(),
            }),
            sent_at_ms: ts,
        }
    }

    #[test]
    fn shared_agent_multi_tenant_routing_prefers_matching_agent_with_webhook() {
        let mut router = ConversationRouter::new();
        let hash = xxh3_64(b"+5511999990001");

        router.record_outbound(
            hash,
            make_ctx("m1", "acct-a", "agent-shared", Some("http://127.0.0.1:9001/a"), 100),
        );
        router.record_outbound(
            hash,
            make_ctx("m2", "acct-b", "agent-shared", None, 200),
        );
        router.record_outbound(
            hash,
            make_ctx("m3", "acct-c", "agent-other", Some("http://127.0.0.1:9003/c"), 300),
        );

        // Pass 1: matching agent-shared with webhook -> acct-a (m1), not newer acct-b (no webhook) or acct-c (other agent).
        let owner = router.resolve_inbound_owner(hash, Some("agent-shared")).unwrap();
        assert_eq!(owner.account_id, "acct-a");
        assert_eq!(owner.msg_id, "m1");

        // Matching agent-other with webhook -> acct-c (m3).
        let other = router.resolve_inbound_owner(hash, Some("agent-other")).unwrap();
        assert_eq!(other.account_id, "acct-c");

        // Unknown agent must NOT leak inbound MO messages to another tenant's webhook.
        assert!(router
            .resolve_inbound_owner(hash, Some("agent-missing"))
            .is_none());

        // No agent specified -> most recent with webhook -> acct-c (m3).
        let no_agent = router.resolve_inbound_owner(hash, None).unwrap();
        assert_eq!(no_agent.account_id, "acct-c");
    }

    #[test]
    fn resolves_matching_agent_without_webhook_before_unrelated_webhook() {
        let mut router = ConversationRouter::new();
        let hash = xxh3_64(b"+5511999990002");

        router.record_outbound(hash, make_ctx("m1", "acct-a", "agent-1", None, 100));
        router.record_outbound(
            hash,
            make_ctx("m2", "acct-b", "agent-2", Some("http://127.0.0.1:9002/b"), 200),
        );

        let owner = router.resolve_inbound_owner(hash, Some("agent-1")).unwrap();
        assert_eq!(owner.account_id, "acct-a");
        assert_eq!(owner.msg_id, "m1");
    }

    #[test]
    fn resolves_most_recent_entry_when_no_webhooks_exist() {
        let mut router = ConversationRouter::new();
        let hash = xxh3_64(b"+5511999990003");

        router.record_outbound(hash, make_ctx("m1", "acct-a", "agent-1", None, 100));
        router.record_outbound(hash, make_ctx("m2", "acct-b", "agent-2", None, 200));

        let owner = router.resolve_inbound_owner(hash, None).unwrap();
        assert_eq!(owner.msg_id, "m2");
        assert_eq!(owner.account_id, "acct-b");
    }

    #[test]
    fn respects_max_history_per_msisdn_bound() {
        let mut router = ConversationRouter::with_limits(100, 3);
        let hash = xxh3_64(b"+5511999990004");

        for i in 1..=5 {
            let url = if i == 1 {
                Some("http://127.0.0.1:9000/old")
            } else {
                None
            };
            router.record_outbound(
                hash,
                make_ctx(&format!("m{i}"), "acct", "agent", url, i as u64),
            );
        }

        // m1 (the only one with a webhook) and m2 were evicted; history contains [m3, m4, m5].
        let owner = router.resolve_inbound_owner(hash, Some("agent")).unwrap();
        assert_eq!(owner.msg_id, "m5");
        assert!(owner.webhook.is_none());
        assert_eq!(router.len(), 1);
    }

    #[test]
    fn respects_max_tracked_numbers_bound() {
        let mut router = ConversationRouter::with_limits(3, 2);
        let h1 = xxh3_64(b"+5511900000001");
        let h2 = xxh3_64(b"+5511900000002");
        let h3 = xxh3_64(b"+5511900000003");
        let h4 = xxh3_64(b"+5511900000004");

        router.record_outbound(h1, make_ctx("m1", "a1", "ag", None, 1));
        router.record_outbound(h2, make_ctx("m2", "a2", "ag", None, 2));
        router.record_outbound(h3, make_ctx("m3", "a3", "ag", None, 3));
        assert_eq!(router.len(), 3);

        // Updating an existing key must not evict another entry.
        router.record_outbound(h1, make_ctx("m1b", "a1", "ag", None, 4));
        assert_eq!(router.len(), 3);
        assert!(router.resolve_inbound_owner(h1, None).is_some());

        // Inserting a 4th distinct key evicts the oldest inserted key (h1).
        router.record_outbound(h4, make_ctx("m4", "a4", "ag", None, 5));
        assert_eq!(router.len(), 3);
        assert!(router.resolve_inbound_owner(h1, None).is_none());
        assert!(router.resolve_inbound_owner(h2, None).is_some());
        assert!(router.resolve_inbound_owner(h3, None).is_some());
        assert!(router.resolve_inbound_owner(h4, None).is_some());
    }
}
