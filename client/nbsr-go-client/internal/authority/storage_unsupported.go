//go:build !windows && (!linux || !roadmap_fixture)

package authority

func ResolveEnrollmentStatePaths() (EnrollmentStatePaths, error) {
	return EnrollmentStatePaths{}, ErrStorageUnsupported
}

func ResolveEnrollmentStatePathsForTest(root string) (EnrollmentStatePaths, error) {
	return EnrollmentStatePaths{}, ErrStorageUnsupported
}

func AcquireEnrollmentStateLock(_ EnrollmentStatePaths) (*EnrollmentStateLock, error) {
	return nil, ErrStorageUnsupported
}

func validateEnrollmentStatePaths(EnrollmentStatePaths) error {
	return ErrStorageUnsupported
}
