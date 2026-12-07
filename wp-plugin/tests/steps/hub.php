<?php
$W = getenv('WORK') ?: __DIR__;
// fake hub /api/store: one backup piece per PUT
parse_str($_SERVER['QUERY_STRING'] ?? '', $q);
if ($_SERVER['REQUEST_METHOD'] !== 'PUT' || !preg_match('/^[\w.-]+\.zip$/', $q['name'] ?? '') || ($q['part'] ?? 0) < 1) { http_response_code(401); exit; }
if (getenv('FAILFIRST') && !file_exists($GLOBALS['W'] . "/pieces/failed-{$q['part']}")) { touch($GLOBALS['W'] . "/pieces/failed-{$q['part']}"); http_response_code(502); echo 'storage hiccup'; exit; }
@mkdir($GLOBALS['W'] . '/pieces');
file_put_contents(sprintf('%s/pieces/%s.p%03d', $GLOBALS['W'], $q['name'], $q['part']), file_get_contents('php://input'));
http_response_code(201);
