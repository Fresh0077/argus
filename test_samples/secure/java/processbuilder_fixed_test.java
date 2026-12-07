import javax.servlet.http.HttpServletRequest;

public class PingServlet {
    public Process ping(HttpServletRequest request) throws Exception {
        String host = request.getParameter("host");
        if (host == null || host.startsWith("-") || !host.matches("[0-9.]+")) {
            throw new IllegalArgumentException("invalid host");
        }
        return new ProcessBuilder("ping", "-c", "1", host).start();
    }
}
