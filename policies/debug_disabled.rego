# METADATA
# title: Debug mode must be disabled
# description: Debug mode exposes stack traces and internal state, so it must be explicitly disabled in the application configuration.
# scope: package
# custom:
#   id: APP-002
#   avd_id: AVD-APP-002
#   severity: MEDIUM
#   short_code: debug-mode-disabled
#   recommended_action: Set app.debug to false.
#   input:
#     selector:
#       - type: yaml
package user.app002

import rego.v1

deny contains msg if {
	input.app.debug == true
	msg := "Debug mode is enabled (app.debug = true); it must be disabled."
}

deny contains msg if {
	not debug_declared
	msg := "Debug mode is not explicitly disabled in the application configuration."
}

debug_declared if {
	input.app.debug == true
}

debug_declared if {
	input.app.debug == false
}
