public class Calculator {
    public int apply(String op, int left, int right) {
        return switch (op) {
            case "add" -> left + right;
            case "sub" -> left - right;
            default -> throw new IllegalArgumentException("unsupported operation");
        };
    }
}
