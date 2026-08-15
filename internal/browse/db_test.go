package browse

import (
	"strings"
	"testing"
)

// Every identifier reaching a query is checked here first, because the browser
// builds SQL by concatenation rather than with placeholders: engines do not
// accept a bound parameter where a table name goes.
func TestCheckIdentifierRefusesInjection(t *testing.T) {
	bad := []string{
		"users; DROP TABLE users",
		"users`",
		"users' OR '1'='1",
		"users WHERE 1=1",
		"../etc/passwd",
		"",
		"users\ttab",
		"users\nnewline",
		"-leading-hyphen",
	}
	for _, name := range bad {
		if err := checkIdentifier(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestCheckIdentifierAcceptsRealTableNames(t *testing.T) {
	good := []string{"users", "courts_backup_20260728_0153", "x402_deliveries", "PascalCase", "t1", "_private"}
	for _, name := range good {
		if err := checkIdentifier(name); err != nil {
			t.Errorf("refused %q: %v", name, err)
		}
	}
}

func TestSecretColumnsAreMasked(t *testing.T) {
	masked := []string{"password", "password_hash", "api_key", "apiKey", "stripe_secret",
		"access_token", "wallet_seed", "private_key", "card_number", "cvv", "totp_secret"}
	for _, name := range masked {
		if !secretColumn.MatchString(name) {
			t.Errorf("%q should be masked", name)
		}
	}

	plain := []string{"id", "email", "created_at", "amount", "status", "destination_tag"}
	for _, name := range plain {
		if secretColumn.MatchString(name) {
			t.Errorf("%q should not be masked", name)
		}
	}
}

func TestMysqlCellExpressionMasksAndTruncates(t *testing.T) {
	secret := mysqlCellExpression(Column{Name: "password", Type: "varchar(255)", Masked: true})
	if strings.Contains(secret, "CAST") || !strings.Contains(secret, "••••••") {
		t.Fatalf("a masked column still selected its value: %s", secret)
	}

	blob := mysqlCellExpression(Column{Name: "payload", Type: "longblob"})
	if !strings.Contains(blob, "HEX(") {
		t.Fatalf("a blob was not hex encoded: %s", blob)
	}

	text := mysqlCellExpression(Column{Name: "body", Type: "text"})
	if !strings.Contains(text, "LEFT(") {
		t.Fatalf("a text column was not truncated in SQL: %s", text)
	}
}

func TestQuoteLiteralEscapes(t *testing.T) {
	if got := quoteLiteral(`o'brien`); got != `'o\'brien'` {
		t.Fatalf("got %s", got)
	}
	if got := quoteLiteral(`back\slash`); got != `'back\\slash'` {
		t.Fatalf("got %s", got)
	}
}
