package dev.tsk.sample.user;

import dev.tsk.auth.adapter.jpa.entity.JpaBaseUser;
import dev.tsk.auth.core.user.Sensitive;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.LocalDate;

/**
 * HOW TO EXTEND THE LIBRARY'S USER, in one file.
 *
 * <p>tsk-auth ships a minimal user (id, email, username, phone, status, verification flags, MFA flags,
 * timestamps). Your application usually needs more. You add your own fields by extending {@link JpaBaseUser}
 * (for MongoDB: {@code BaseUser} with {@code @Document}). You write <b>no controller, no mapper and no request
 * class</b>: the library's sign-up, profile, update and admin endpoints read and write your fields by themselves.
 *
 * <h3>The four steps</h3>
 * <ol>
 *   <li><b>This class.</b> {@code @Entity}, your own table name, {@code extends JpaBaseUser}, a no-argument
 *       constructor, and your fields.</li>
 *   <li><b>A migration</b> that creates the table with the base columns <i>and</i> yours:
 *       {@code db/sample/migration/V1__sample_users.sql}. The library does not create your table.</li>
 *   <li><b>Run that migration</b> with a {@code Flyway} bean of your own ({@code SampleFlywayConfig}). Spring
 *       Boot's automatic Flyway backs off because the JPA adapter already defines one.</li>
 *   <li><b>Nothing else.</b> With exactly one class that extends the base user, the adapter finds it. (With
 *       several, name the one to use in {@code tsk.auth.user.type}.)</li>
 * </ol>
 *
 * <h3>Rules that matter</h3>
 * <ul>
 *   <li><b>JPA annotations go on the getters.</b> {@code JpaBaseUser} puts {@code @Id} on a getter, so the whole
 *       hierarchy uses property access, and Hibernate ignores {@code @Column}, {@code @Enumerated} and the like on
 *       fields. Bean Validation annotations ({@code @NotBlank}, {@code @Size}...) go on the fields.</li>
 *   <li>A custom field cannot reuse a name the profile already has ({@code email}, {@code status}, {@code name},
 *       {@code createdAt}...). Startup fails and tells you which one.</li>
 *   <li>Relations to other entities are not exposed as custom fields. Serve those from your own endpoint.</li>
 *   <li>Mark anything only the server may know with {@link Sensitive}: it is never returned and never accepted.</li>
 * </ul>
 *
 * <h3>What the endpoints do with these fields</h3>
 * <pre>
 *   displayName   required at sign-up (400 if missing or the wrong length)
 *   birthDate     optional ISO date, e.g. 1994-05-01 (400 if it is not a date)
 *   plan          optional, FREE or PRO (400 for anything else); defaults to FREE
 *   companyId     returned in the profile but a client cannot change it (see read-only-fields in application.yml)
 *   internalScore @Sensitive: never in any response, silently ignored if a client sends it
 * </pre>
 */
@Entity
@Table(name = "sample_users")
public class SampleUser extends JpaBaseUser {

    public enum Plan { FREE, PRO }

    @NotBlank
    @Size(min = 2, max = 60)
    private String displayName;

    private LocalDate birthDate;

    private Plan plan = Plan.FREE;

    @Size(max = 40)
    @Pattern(regexp = "[A-Za-z0-9_-]*", message = "may contain letters, digits, - and _")
    private String companyId;

    @Min(0)
    @Max(1000)
    @Sensitive
    private int internalScore;

    /** Required by JPA. */
    public SampleUser() {
    }

    @Column(name = "display_name", length = 60)
    public String getDisplayName() {
        return displayName;
    }

    public void setDisplayName(String displayName) {
        this.displayName = displayName;
    }

    @Column(name = "birth_date")
    public LocalDate getBirthDate() {
        return birthDate;
    }

    public void setBirthDate(LocalDate birthDate) {
        this.birthDate = birthDate;
    }

    @Enumerated(EnumType.STRING)
    @Column(name = "plan", nullable = false, length = 20)
    public Plan getPlan() {
        return plan;
    }

    public void setPlan(Plan plan) {
        this.plan = plan;
    }

    @Column(name = "company_id", length = 40)
    public String getCompanyId() {
        return companyId;
    }

    public void setCompanyId(String companyId) {
        this.companyId = companyId;
    }

    @Column(name = "internal_score", nullable = false)
    public int getInternalScore() {
        return internalScore;
    }

    public void setInternalScore(int internalScore) {
        this.internalScore = internalScore;
    }
}
