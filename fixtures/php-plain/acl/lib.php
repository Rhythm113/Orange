<?php
/*
 * Orange fixture php-plain/acl: acl_allows() comes from a library that is
 * not part of the scan, so the check is a guard of unknown kind (D42).
 * Author: Rhythm113
 */

function must_be_staff()
{
    if (!acl_allows('staff')) {
        http_response_code(403);
        exit;
    }
}

function staff_report($month)
{
    return 'Report for ' . htmlspecialchars($month);
}
