# Hardened twin: ACLs on, default_policy deny, nothing granted to the anonymous token.
# The token is a lab-only UUID (also in lib.sh). It is the agent token and the service's
# registration token too, so the node and the service reach the catalog, which then
# holds data that anonymous requests do not see.
datacenter = "lab1"
node_name = "consul-acl"
server = true
bootstrap_expect = 1
client_addr = "0.0.0.0"
ui_config { enabled = true }
disable_update_check = true
acl {
  enabled = true
  default_policy = "deny"
  enable_token_persistence = true
  tokens {
    initial_management = "c0ffee00-1ab0-4000-8000-000000000156"
    agent = "c0ffee00-1ab0-4000-8000-000000000156"
  }
}
services {
  name = "billing-db"
  port = 5432
  token = "c0ffee00-1ab0-4000-8000-000000000156"
}
