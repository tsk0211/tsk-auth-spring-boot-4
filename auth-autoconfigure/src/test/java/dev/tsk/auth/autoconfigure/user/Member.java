package dev.tsk.auth.autoconfigure.user;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.user.Sensitive;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.LocalDate;

/** A developer's own user class, as the tests use it: extra fields, some validated, some sensitive. */
public class Member extends BaseUser {

    public enum Tier { FREE, GOLD }

    @NotBlank @Size(max = 20)
    private String companyName;

    @Min(0) @Max(120)
    private Integer age;

    private LocalDate birthDate;
    private Tier tier = Tier.FREE;
    private boolean newsletter;
    private int visits;

    /** Server-decided: never read or written through an endpoint. */
    @Sensitive
    private int internalScore = 7;

    @Sensitive
    private String billingId = "bill-1";

    /** Set once by the application; clients may see it but not change it. */
    private final String createdVia = "web";

    /** Read-only through configuration rather than an annotation. */
    private String locked = "initial";

    private static final String CONSTANT = "not a profile field";
    private transient String cache = "not a profile field either";

    public String getCompanyName() { return companyName; }
    public void setCompanyName(String companyName) { this.companyName = companyName; }
    public Integer getAge() { return age; }
    public LocalDate getBirthDate() { return birthDate; }
    public Tier getTier() { return tier; }
    public boolean isNewsletter() { return newsletter; }
    public int getVisits() { return visits; }
    public int getInternalScore() { return internalScore; }
    public String getBillingId() { return billingId; }
    public String getCreatedVia() { return createdVia; }
    public String getLocked() { return locked; }
}
