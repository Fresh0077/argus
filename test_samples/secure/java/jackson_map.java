import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;

public class ConfigReader {
    private final ObjectMapper mapper = new ObjectMapper();

    public Map<String, Object> read(String body) throws Exception {
        return mapper.readValue(body, new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
    }
}
