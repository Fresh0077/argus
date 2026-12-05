import java.io.ObjectInputStream;
import javax.servlet.http.HttpServletRequest;

public class StateServlet {
    public Object readState(HttpServletRequest request) throws Exception {
        ObjectInputStream input = new ObjectInputStream(request.getInputStream());
        return input.readObject();
    }
}
