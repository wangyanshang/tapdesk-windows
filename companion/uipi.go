package companion

import "errors"

// ErrCodeUIPIElevatedForeground is returned when Windows UIPI prevents a Medium-IL
// process from switching focus away from an elevated High-IL foreground window (e.g. Task Manager).
const ErrCodeUIPIElevatedForeground = "UIPI_ELEVATED_FOREGROUND"

// CodedError attaches a structured machine-readable ErrorCode to an error value.
type CodedError struct {
	Code    string
	Message string
}

func (e *CodedError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

// ErrorCodeOf extracts the structured error code from err if it wraps a *CodedError.
func ErrorCodeOf(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) && ce != nil {
		return ce.Code
	}
	return ""
}

// UIPIStatus reports current Windows privilege-isolation state for additive CompanionStatus JSON fields.
type UIPIStatus struct {
	IsElevated         bool
	ForegroundElevated bool
	UIPIBlocked        bool
}

// ComputeUIPIBlocked returns true when this process is non-elevated and either the foreground
// window belongs to an elevated process or SendInput recently returned 0 events sent.
func ComputeUIPIBlocked(isElevated, foregroundElevated, recentBlockedInput bool) bool {
	return !isElevated && (foregroundElevated || recentBlockedInput)
}

// BuildUIPIStatus queries current and foreground elevation state and combines it with recent SendInput telemetry.
func BuildUIPIStatus(recentBlockedInput bool) UIPIStatus {
	isElev := IsCurrentProcessElevated()
	fgElev := IsForegroundWindowElevated()
	return UIPIStatus{
		IsElevated:         isElev,
		ForegroundElevated: fgElev,
		UIPIBlocked:        ComputeUIPIBlocked(isElev, fgElev, recentBlockedInput),
	}
}
