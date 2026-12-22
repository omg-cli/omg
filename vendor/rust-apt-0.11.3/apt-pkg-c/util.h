#pragma once
#include <apt-pkg/algorithms.h>
#include <apt-pkg/cachefile.h>
#include <apt-pkg/install-progress.h>
#include <apt-pkg/pkgsystem.h>
#include <apt-pkg/version.h>
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>
#include "rust/cxx.h"

#include "types.h"

/// Internal Helper Functions.
/// Do not expose these on the Rust side - only for use on the C++ side.
///
/// Handle any apt errors and return result to rust.
inline void handle_errors() {
	// !_error->empty() will cause a Result when there are only warnings
	// Instead use PendingErr()
	// Actual handling of the errors is done in rust
	if (_error->PendingError()) { throw std::runtime_error("convert to AptErrors"); }
}

/// Handle the situation where a string is null and return a result to rust
inline const char* handle_str(const char* str) {
	if (!str || *str == '\0') { throw std::runtime_error("&str doesn't exist"); }
	return str;
}

/// Convert a nullable C string to a `rust::Str`, returning `""` on null.
inline str safe_str(const char* value) { return value != nullptr ? str(value) : str(); }

/// Check if a string exists and return a Result to rust
inline String handle_string(std::string string) {
	if (string.empty()) { throw std::runtime_error("String doesn't exist"); }
	return string;
}

//////////////////////////////////
/// End Internal Helper Functions.
//////////////////////////////////

/// Compare two package version strings.
inline i32 cmp_versions(str ver1, str ver2) {
	if (!_system) { pkgInitSystem(*_config, _system); }
	if (!_system || !_system->VS) {
		throw std::runtime_error("APT packaging system version comparator is unavailable.");
	}

	// APT's numeric fragment loops can inspect the byte at the end pointer.
	// Rust slices need not end at a NUL, so provide owned terminated copies.
	const std::string left(ver1.data(), ver1.size());
	const std::string right(ver2.data(), ver2.size());
	return _system->VS->DoCmpVersion(left.data(), left.data() + left.size(),
	                                 right.data(), right.data() + right.size());
}

/// Return an APT-styled progress bar (`[####  ]`).
inline String get_apt_progress_string(f32 percent, u32 output_width) {
	return APT::Progress::PackageManagerFancy::GetTextProgressStr(percent, output_width);
}

inline String quote_string(str string, String bad) {
	return QuoteString(std::string(string), bad.c_str());
}

/// Lock the APT lockfile.
inline void apt_lock() {
	if (!_system) { pkgInitSystem(*_config, _system); }
	if (!_system) { throw std::runtime_error("APT packaging system is unavailable."); }
	_system->Lock();
	handle_errors();
}

/// Unlock the APT lockfile.
inline void apt_unlock() {
	// This can only throw an error that says "Not Locked"
	// By setting NoErrors true, this will return false instead
	// This is largely irrelevant and will be a void function
	if (!_system) { return; }
	_system->UnLock(true);
}

/// Lock the Dpkg lockfile.
inline void apt_lock_inner() {
	if (!_system) { pkgInitSystem(*_config, _system); }
	if (!_system) { throw std::runtime_error("APT packaging system is unavailable."); }
	_system->LockInner();
	handle_errors();
}

/// Unlock the Dpkg lockfile.
inline void apt_unlock_inner() {
	// UnlockInner can not throw an error and always returns true.
	if (!_system) { return; }
	_system->UnLockInner();
}

/// Check if the lockfile is locked.
inline bool apt_is_locked() { return _system != nullptr && _system->IsLocked(); }
