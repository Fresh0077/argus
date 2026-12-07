import javax.servlet.http.HttpServletRequest;
import org.owasp.encoder.Encode;

public class EchoServlet {
    public String echo(HttpServletRequest request) {
        String q = request.getParameter("q");
        return Encode.forHtml(q);
    }
}
