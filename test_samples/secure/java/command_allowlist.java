import java.util.List;
import java.util.Set;

public class PingTool {
    private static final Set<String> ALLOWED = Set.of("127.0.0.1", "localhost");

    public Process ping(String host) throws Exception {
        if (!ALLOWED.contains(host)) {
            throw new IllegalArgumentException("denied");
        }
        return new ProcessBuilder(List.of("ping", "-c", "1", host)).start();
    }
}
