package strategy

// SingleFlightREALITYStrategy is available only when explicitly selected. It
// shares the manager's REALITY handshake gate and adds a global lane for its own
// handshake starts, while retaining the shared per-SNI limit. The wire format
// and server requirements remain identical to baseline REALITY.
type SingleFlightREALITYStrategy struct {
	*REALITYStrategy
}

func (s *SingleFlightREALITYStrategy) Name() string {
	return "REALITY Single Flight"
}

func (s *SingleFlightREALITYStrategy) ID() string {
	return "reality_singleflight"
}

func (s *SingleFlightREALITYStrategy) Priority() int {
	return 1000 // Experimental; select explicitly with -strategy.
}

func (s *SingleFlightREALITYStrategy) Description() string {
	return "REALITY with cross-donor single-flight handshake starts and a 450 ms to <600 ms spacing reservation"
}
