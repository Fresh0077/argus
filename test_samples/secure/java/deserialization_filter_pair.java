import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import javax.servlet.http.HttpServletRequest;

public class StateServlet {
    public Object readState(HttpServletRequest request) throws Exception {
        ObjectInputStream input = new ObjectInputStream(request.getInputStream());
        input.setObjectInputFilter(ObjectInputFilter.Config.createFilter("example.dto.*;!*"));
        return input.readObject();
    }
}
