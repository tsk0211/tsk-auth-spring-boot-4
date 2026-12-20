package dev.tsk.email.template;

/** A plain, table-based layout that renders in every mail client: app name on top, footer below. */
public class TskEmailLayout implements EmailLayout {

    private final Branding branding;

    public TskEmailLayout(Branding branding) {
        this.branding = branding;
    }

    @Override
    public String wrapHtml(String bodyHtml, LayoutExtras extras) {
        String app = TemplateEngine.escapeHtml(branding.appName());
        StringBuilder footer = new StringBuilder();
        if (extras != null && extras.footerHtml() != null && !extras.footerHtml().isBlank()) {
            footer.append(extras.footerHtml()).append("<br><br>");
        }
        if (branding.supportUrl() != null) {
            footer.append("Need help? <a href=\"").append(TemplateEngine.escapeHtml(branding.supportUrl()))
                    .append("\" style=\"color:").append(branding.accentColor()).append("\">Contact support</a><br>");
        }
        footer.append("Sent by ").append(app);
        return "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head>"
                + "<body style=\"margin:0;padding:0;background:#f4f5f7;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2933;\">"
                + "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"background:#f4f5f7;padding:24px 0;\"><tr><td align=\"center\">"
                + "<table role=\"presentation\" width=\"560\" cellpadding=\"0\" cellspacing=\"0\" style=\"max-width:560px;width:100%;background:#ffffff;border-radius:8px;\">"
                + "<tr><td style=\"padding:20px 28px;border-bottom:3px solid " + branding.accentColor() + ";font-size:18px;font-weight:600;\">" + app + "</td></tr>"
                + "<tr><td style=\"padding:28px;font-size:15px;line-height:1.6;\">" + bodyHtml + "</td></tr>"
                + "<tr><td style=\"padding:16px 28px 24px;font-size:12px;line-height:1.5;color:#6b7280;border-top:1px solid #e5e7eb;\">" + footer + "</td></tr>"
                + "</table></td></tr></table></body></html>";
    }

    @Override
    public String wrapText(String bodyText, LayoutExtras extras) {
        StringBuilder sb = new StringBuilder();
        sb.append(branding.appName()).append("\n\n").append(bodyText.strip()).append("\n\n--\n");
        if (extras != null && extras.footerText() != null && !extras.footerText().isBlank()) {
            sb.append(extras.footerText().strip()).append("\n\n");
        }
        if (branding.supportUrl() != null) sb.append("Need help? ").append(branding.supportUrl()).append('\n');
        sb.append("Sent by ").append(branding.appName()).append('\n');
        return sb.toString();
    }
}
