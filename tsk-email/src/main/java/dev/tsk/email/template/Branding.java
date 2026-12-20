package dev.tsk.email.template;

import dev.tsk.email.support.EmailAddresses;

import java.util.regex.Pattern;

/** The look-and-feel inputs of the fixed header and footer. Values are sanitised on creation. */
public record Branding(String appName, String accentColor, String supportUrl) {

    private static final Pattern HEX = Pattern.compile("#[0-9a-fA-F]{3,8}");

    public Branding {
        appName = appName == null || appName.isBlank() ? "App" : EmailAddresses.stripLineBreaks(appName);
        accentColor = accentColor != null && HEX.matcher(accentColor).matches() ? accentColor : "#2563eb";
        supportUrl = TemplateEngine.isHttpUrl(supportUrl) ? supportUrl : null;
    }

    public static Branding defaults() {
        return new Branding(null, null, null);
    }
}
