<?php
// appc install: tailnet outbound NAT + Unbound custom options (marked block). Idempotent.
require_once("config.inc"); require_once("filter.inc"); require_once("services.inc"); require_once("unbound.inc");
$rules = config_get_path('nat/outbound/rule', []);
$have = array_column($rules, 'descr');
$add = [
  ['[appc] Tailnet v4 to WAN', 'inet', '100.64.0.0/10'],
  ['[appc] Tailnet v6 NAT66 to WAN', 'inet6', 'fd7a:115c:a1e0::/48'],
];
foreach ($add as [$d, $proto, $net]) {
  if (in_array($d, $have)) continue;
  $rules[] = ['source' => ['network' => $net], 'sourceport' => '', 'descr' => $d, 'target' => '',
    'interface' => 'wan', 'poolopts' => '', 'source_hash_key' => '', 'ipprotocol' => $proto,
    'destination' => ['any' => ''], 'created' => make_config_revision_entry(), 'updated' => make_config_revision_entry()];
}
config_set_path('nat/outbound/rule', $rules);
$c = base64_decode(config_get_path('unbound/custom_options', ''));
if (strpos($c, '# appc-begin') === false) {
  $c = rtrim($c) . "\n\n# appc-begin\nserver:\nmodule-config: \"python python validator iterator\"\naccess-control: 100.64.0.0/10 allow\naccess-control: fd7a:115c:a1e0::/48 allow\npython:\npython-script: appchook.py\n# appc-end\n";
  config_set_path('unbound/custom_options', base64_encode($c));
}
write_config('appc: tailnet outbound NAT + unbound appchook');
filter_configure();
echo "ok\n";
