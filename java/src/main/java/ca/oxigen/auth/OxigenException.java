package ca.oxigen.auth;

/** A failure with a stable machine-readable code, plus the HTTP status and API error when there was one. */
public class OxigenException extends RuntimeException {
  private final String code;
  private final Integer status;
  private final String error;

  public OxigenException(String code, String message) {
    this(code, message, null, null);
  }

  public OxigenException(String code, String message, Integer status, String error) {
    super(message);
    this.code = code;
    this.status = status;
    this.error = error;
  }

  public String code() { return code; }
  public Integer status() { return status; }
  public String error() { return error; }
}
