<?php
// appc rollback: remove [appc] NAT rules and the Unbound custom-options block, reload.
require_once("config.inc"); require_once("filter.inc"); require_once("services.inc"); require_once("unbound.inc");
$rules = array_values(array_filter(config_get_path('nat/outbound/rule', []), fn($r) => strpos($r['descr'] ?? '', '[appc]') !== 0));
config_set_path('nat/outbound/rule', $rules);
$c = base64_decode(config_get_path('unbound/custom_options', ''));
$c = preg_replace('/\n*# appc-begin.*?# appc-end\n?/s', "\n", $c);
config_set_path('unbound/custom_options', base64_encode($c));
write_config('appc: rollback');
filter_configure();
services_unbound_configure();
echo "rolled back\n";
