require "test_helper"
require "timeout"

class HomographicSpoofing::Sanitizer::IdnTest < ActiveSupport::TestCase
  test "sanitize" do
    assert_sanitize "င၀ဂခဂ.xn--titter-345b.net.mm", "င၀ဂခဂ.tᴡitter.net.mm"
    assert_sanitize "twitter.com", "twitter.com"
  end

  test "sanitize quotation-mark look-alikes" do
    assert_sanitize "gmail.com", "gmail.com"
    assert_sanitize "xn--gmail-h2c.com", "gmail\u02bc.com"
  end

  test "log violations" do
    logged_io = StringIO.new
    previous_logger, HomographicSpoofing::Sanitizer::Idn.logger = HomographicSpoofing::Sanitizer::Idn.logger, ActiveSupport::Logger.new(logged_io)

    assert_sanitize "xn--titter-345b.google.com", "tᴡitter.google.com"
    assert_match /EmailIDN Spoofing detected for: "[a-z_]+" on: "tᴡitter"/, logged_io.string
  ensure
    HomographicSpoofing::Sanitizer::Idn.logger = previous_logger
  end

  test "sanitize uppercase and mixed-case confusable domain" do
    assert_sanitize "xn--pple-43d.com", "Аpple.com"
    assert_sanitize "APPLE.com", "APPLE.com"
  end

  # Ⱥ (U+023A) lowercases to ⱥ (U+2C65) under String#downcase but not under
  # regexp case folding, so recovering the original-cased label positionally —
  # rather than via /i — is what lets this uppercase spoof be sanitized.
  test "sanitize confusable domain with a special-cased character" do
    assert_sanitize "xn--pple-k49b.com", "Ⱥpple.com"
  end

  # İ (U+0130) lowercases to two codepoints (i + combining dot), so the label's
  # original casing is recovered by matching lowercase content rather than a
  # character offset, which the length change would otherwise shift.
  test "sanitize confusable domain with a length-changing lowercase" do
    assert_sanitize "xn--ipple-7fd.com", "İpple.com"
  end

  # PublicSuffix strips surrounding whitespace the raw domain still carries, so a
  # fixed offset into the domain would miss the label; content matching does not.
  test "sanitize confusable domain with surrounding whitespace" do
    assert_sanitize " xn--pple-43d.com ", " Аpple.com "
  end

  # Per-label detection means the offending label is punycoded as a whole
  # component, not as a substring: a benign sibling that merely contains the
  # same character (магазин contains the digit-look-alike Cyrillic "з") must be
  # left intact.
  test "sanitize an offending label that is a substring of a benign sibling label" do
    assert_sanitize "магазин.xn--g1a.example.com", "магазин.з.example.com"
  end

  test "sanitize labels under wildcard public suffixes" do
    assert_sanitize "xn--80aa0cbo65f.mm", "раураӏ.mm"
    assert_sanitize "xn--80aa0cbo65f.nom.br", "раураӏ.nom.br"
    assert_sanitize "login.xn--80aa0cbo65f.mm", "login.раураӏ.mm"
    # The same label in two casings: both are encoded. dnsruby 2 lowercases a
    # label before encoding it and dnsruby 1 encodes it as written, so the
    # expected encoding of the uppercase label comes from the installed version.
    assert_sanitize "#{Dnsruby::Name.punycode("РАУРАӀ")}.xn--80aa0cbo65f.mm", "РАУРАӀ.раураӏ.mm"
    # A benign label that contains a detected one is left intact.
    assert_sanitize "магазин.xn--g1a.mm", "магазин.з.mm"
    assert_sanitize "xn--g1a.магазин.mm", "з.магазин.mm"
  end

  # A spoofed label repeated in different casing must be sanitized at every
  # position, each occurrence punycoded from its own spelling.
  test "sanitize a confusable label repeated with different casing across labels" do
    assert_sanitize "xn--pple-43d.xn--pple-43d.example.com", "Аpple.аpple.example.com"
  end

  # The offending label's original casing must be recovered at a label boundary,
  # not from its appearance inside a longer sibling. The standalone "з" is the
  # attack; the "З" inside "магаЗин" is incidental and must be left intact.
  test "sanitize an offending label whose lowercase appears inside a sibling label" do
    assert_sanitize "магаЗин.xn--g1a.example.com", "магаЗин.з.example.com"
  end

  test "sanitize an offending label with inner whitespace in its original casing" do
    assert_sanitize "xn-- b-6kc.com", "А b.com"
  end

  # Punycode keeps ASCII characters as written, so the encoded label is
  # inserted literally, never read as a replacement pattern ("\\`").
  test "sanitize an offending label carrying a backslash sequence" do
    assert_sanitize "xn--\\`1-5cd.example.com", "а\\`1.example.com"
  end

  test "sanitize an offending label that keeps trailing whitespace" do
    assert_sanitize "xn-- -7sb.com", "А .com"
  end

  # PublicSuffix removes only the field's leading padding, so the first label
  # is reported as "А " while its component reads " А ".
  test "sanitize an offending label that keeps trailing whitespace after leading padding" do
    assert_sanitize " xn-- -7sb.xn-- -7sb.com", " А .А .com"
  end

  # Only the label that carries the space is offending; its sibling without
  # one stays as written.
  test "sanitize a whitespace-carrying label but not its sibling without the whitespace" do
    assert_sanitize "xn-- -otblr.мир.ru", "мир .мир.ru"
    assert_sanitize "мир.xn-- -otblr.ru", "мир.мир .ru"
  end

  test "sanitize many distinct offending labels with whitespace in linear time" do
    labels = (1..8_000).map { |i| "а#{i} " }
    sanitized = Timeout.timeout(5) { HomographicSpoofing::Sanitizer::Idn.sanitize("#{labels.join(".")}.example.com") }
    assert_equal "#{labels.map { |label| Dnsruby::Name.punycode(label) }.join(".")}.example.com", sanitized
  end

  test "sanitize a domain with many offending labels in linear time" do
    domain = ([ "з" ] * 5_000).join(".") + ".example.com"
    sanitized = Timeout.timeout(5) { HomographicSpoofing::Sanitizer::Idn.sanitize(domain) }
    assert_equal ([ "xn--g1a" ] * 5_000).join(".") + ".example.com", sanitized
  end

  # The email-address path scopes each replacement to the component it came
  # from; the bare-IDN path has a single component — the whole domain — so
  # part-scoping is a no-op here and this stays identical: the offending label
  # "з" is punycoded, its benign sibling "мир" untouched.
  test "part-scoping does not change bare-IDN sanitizing" do
    assert_sanitize "мир.xn--g1a.example.com", "мир.з.example.com"
  end

  # A bare domain has no comments or quoted strings, so an unmatched "(" or '"'
  # must not fold the labels after it into one component: each detected label
  # is punycoded where it stands, never as a substring of a benign sibling.
  test "sanitize the labels after an unmatched parenthesis or quote" do
    assert_sanitize "(.xn--g1a.магазин.example.com", "(.з.магазин.example.com"
    assert_sanitize "\".xn--g1a.магазин.example.com", "\".з.магазин.example.com"
  end

  private
    def assert_sanitize(sanitized, domain)
      assert_equal sanitized, HomographicSpoofing::Sanitizer::Idn.sanitize(domain)
    end
end
