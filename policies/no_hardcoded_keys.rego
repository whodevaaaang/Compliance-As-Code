# METADATA
# title: Hardcoded API key in application configuration
# description: Application configuration must not contain a literal API key value. The key must be supplied at runtime through an environment variable.
# scope: package
# related_resources:
#   - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
# custom:
#   id: APP-001
#   avd_id: AVD-APP-001
#   severity: HIGH
#   short_code: no-hardcoded-api-key
#   recommended_action: Replace credentials.api_key with credentials.api_key_env and read the value from the environment.
#   input:
#     selector:
#       - type: yaml
package user.app001

import rego.v1

deny contains msg if {
	value := input.app.credentials.api_key
	msg := sprintf("Hardcoded API key detected in application configuration (credentials.api_key = %q).", [value])
}
