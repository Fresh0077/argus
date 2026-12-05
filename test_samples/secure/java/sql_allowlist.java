import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.Map;

public class UserQuery {
    private static final Map<String, String> COLUMNS =
        Map.of("name", "name", "created", "created_at");

    public PreparedStatement listUsers(Connection conn, String sort) throws Exception {
        String column = COLUMNS.getOrDefault(sort, "id");
        return conn.prepareStatement("SELECT * FROM users ORDER BY " + column);
    }
}
