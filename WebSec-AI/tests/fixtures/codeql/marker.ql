/**
 * @name WebSec-AI integration fixture marker
 * @description Locates the benign named function in the local test fixture.
 * @kind problem
 * @problem.severity recommendation
 * @id websec/v12-fixture-marker
 */

import python

from Function marker
where marker.getName() = "v12_codeql_fixture_marker"
select marker, "Local integration fixture marker."
