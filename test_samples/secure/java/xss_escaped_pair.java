import java.io.PrintWriter;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class HelloServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        PrintWriter writer = response.getWriter();
        writer.println("<h1>Hello " + org.apache.commons.text.StringEscapeUtils.escapeHtml4(name) + "</h1>");
    }
}
