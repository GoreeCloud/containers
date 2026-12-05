//go:build gc_native_final_qualification && !gc_native_qualification && !gc_release_candidate && !gc_native_observation_preview

package main

// The final version number is a build identity, not release authorization.
// Official distribution requires independent acceptance and owner signature.
const version = "0.1.0"
const restrictedCandidate = true
const nativeQualification = true

const nativeObservationPreview = false
