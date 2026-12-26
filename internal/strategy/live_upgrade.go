package strategy

// PreferLiveUpgrade keeps the initial scan independent from replacement of an
// established session. Polling is an emergency fallback, never a live upgrade.
// A real HTTP/2 dial may replace it, subject to the usual admission checks.
func (m *Manager) PreferLiveUpgrade(next, current Strategy) bool {
	if next.ID() == current.ID() || next.ID() == "http_polling" {
		return false
	}
	if current.ID() == "http_polling" && next.ID() == "http2_stego" {
		// Swap only the base priorities for live replacement. Keep the
		// confidence penalty so a consistently worse H2 cannot displace polling.
		m.mu.RLock()
		defer m.mu.RUnlock()
		return m.scanScoreLocked(next)-float64(next.Priority())+float64(current.Priority()) <
			m.scanScoreLocked(current)-float64(current.Priority())+float64(next.Priority())
	}
	return m.UpgradeRank(next) < m.UpgradeRank(current) && m.ScansBefore(next, current)
}
