from src.dataset.sources.nist_sard import extract_juliet_methods, taxonomy_cwe

JULIET = """
package testcases.example;
public class Example extends AbstractTestCase
{
    public void bad() throws Throwable
    {
        String data = System.getenv("ADD");
        /* POTENTIAL FLAW: data concatenated into SQL statement */
        statement.executeUpdate("update users set name='" + data + "'");
    }

    private void goodG2B() throws Throwable
    {
        String data = "fixed";
        /* POTENTIAL FLAW: data concatenated into SQL statement */
        statement.executeUpdate("update users set name='" + data + "'");
    }

    private void goodB2G() throws Throwable
    {
        String data = System.getenv("ADD");
        /* FIX: Use prepared statement */
        statement = connection.prepareStatement("update users set name=?");
        statement.setString(1, data);
    }

    public void good() throws Throwable
    {
        goodG2B();
        goodB2G();
    }
}
"""


def test_child_cwe_mapping_is_explicit_and_does_not_collapse_unrelated_weaknesses():
    assert taxonomy_cwe("CWE-80") == "CWE-79"
    assert taxonomy_cwe("CWE-23") == "CWE-22"
    assert taxonomy_cwe("CWE-259") == "CWE-798"
    assert taxonomy_cwe("CWE-89") == "CWE-89"
    assert taxonomy_cwe("CWE-328") is None


def test_juliet_extracts_only_unambiguous_methods():
    extracted = extract_juliet_methods(JULIET)
    labels = {name: label for name, _source, label in extracted}
    assert labels["bad"] == 1
    assert labels["goodB2G"] == 0
    assert "goodG2B" not in labels
    assert "good" not in labels
    bad_source = next(source for name, source, _label in extracted if name == "bad")
    assert "goodB2G" not in bad_source
    assert "POTENTIAL FLAW" in bad_source


POINT_FLAW_IF_TRUE = """
package testcases.CWE327_Use_Broken_Crypto;
import testcasesupport.*;
import javax.crypto.Cipher;
public class CWE327_Use_Broken_Crypto__3DES_02 extends AbstractTestCase
{
    private void good2() throws Throwable
    {
        if (true)
        {
            /* FIX: Use a stronger crypto algorithm, AES */
            Cipher aesCipher = Cipher.getInstance("AES");
            aesCipher.init(Cipher.ENCRYPT_MODE, null);
        }
    }

    public void bad() throws Throwable
    {
        if (true)
        {
            /* POTENTIAL FLAW: use weak crypto */
            Cipher cipher = Cipher.getInstance("DESede");
            cipher.init(Cipher.ENCRYPT_MODE, null);
        }
    }
}
"""


def test_juliet_extract_balances_braces_with_if_true():
    """Regression: [^;]* params previously latched onto if (true) and truncated bodies."""
    extracted = extract_juliet_methods(POINT_FLAW_IF_TRUE)
    by_name = {name: source for name, source, _label in extracted}
    assert "good2" in by_name
    assert "bad" in by_name
    for name, source in by_name.items():
        assert source.count("{") == source.count("}"), f"{name} brace imbalance"
        assert "if (true)" in source
    assert "FIX:" in by_name["good2"]
    assert "POTENTIAL FLAW" in by_name["bad"]
