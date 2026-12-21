//go:build !windows && !linux && !darwin

package selfremove

func stageCleaner(p Plan) (platformStage, error) { return legacyStageCleaner(p) }
