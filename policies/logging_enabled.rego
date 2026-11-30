# METADATA
# title: Application logging must be enabled
# description: Application logging must be enabled so that security-relevant events can be recorded and investigated.
# scope: package
# custom:
#   id: APP-003
#   avd_id: AVD-APP-003
#   severity: MEDIUM
#   short_code: logging-enabled
#   recommended_action: Set app.logging.enabled to true.
#   input:
#     selector:
#       - type: yaml
package user.app003

import rego.v1

deny contains msg if {
	input.app.logging.enabled == false
	msg := "Application logging is disabled (app.logging.enabled = false); it must be enabled."
}

deny contains msg if {
	not logging_declared
	msg := "Application logging is not configured in the application configuration."
}

logging_declared if {
	input.app.logging.enabled == true
}

logging_declared if {
	input.app.logging.enabled == false
}
