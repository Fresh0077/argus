import java.io.ObjectInputStream;
import javax.servlet.http.HttpServletRequest;

public class ImportServlet {
    public Object importState(HttpServletRequest request) throws Exception {
        ObjectInputStream stream = new ObjectInputStream(request.getInputStream());
        Object state = stream.readObject();
        return state;
    }
}
