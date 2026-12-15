#include "ouroboros/codec/semver.h"

#include <assert.h>

int main(void)
{
    long v[3];
    ouro_semver_parse("v1.2.3-rc1", v);
    assert(v[0] == 1 && v[1] == 2 && v[2] == 3);

    assert(ouro_semver_compare("0.12.0", "0.13.0") < 0);
    assert(ouro_semver_compare("v1.0.0", "1.0.0") == 0);
    assert(ouro_semver_compare("2.0", "1.9.9") > 0);

    assert(ouro_semver_is_semver("v0.13.0") == 1);
    assert(ouro_semver_is_semver("testing-abc123") == 0);
    assert(ouro_semver_is_safe("v0.13.0-rc_1") == 1);
    assert(ouro_semver_is_safe("../bad") == 0);
    assert(ouro_semver_is_safe("") == 0);
    return 0;
}
