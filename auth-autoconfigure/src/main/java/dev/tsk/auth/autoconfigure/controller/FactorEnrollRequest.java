package dev.tsk.auth.autoconfigure.controller;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Start enrolling a second factor. Only the fields the chosen type needs are read. */
public class FactorEnrollRequest {

    /** TOTP, EMAIL, WEBAUTHN, SMS (whatever providers are enabled). */
    @NotBlank(message = "type is required")
    @Size(max = 32, message = "type must be at most 32 characters")
    private String type;

    /** Name shown in the factor list ("Work phone"). */
    @Size(max = 100, message = "label must be at most 100 characters")
    private String label;

    /** EMAIL: where to send codes; defaults to the account email. */
    @Size(max = 254, message = "address must be at most 254 characters")
    private String address;

    /** SMS: the phone number codes go to. */
    @Size(max = 32, message = "phone must be at most 32 characters")
    private String phone;

    public String getType() { return type; }
    public void setType(String type) { this.type = type; }

    public String getLabel() { return label; }
    public void setLabel(String label) { this.label = label; }

    public String getAddress() { return address; }
    public void setAddress(String address) { this.address = address; }

    public String getPhone() { return phone; }
    public void setPhone(String phone) { this.phone = phone; }
}
