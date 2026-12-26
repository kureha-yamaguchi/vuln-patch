package fixture;
public final class Regression {
    public static void main(String[] args) {
        if (Subject.choose(1) != 1) throw new AssertionError("positive case");
        if (Subject.choose(0) != 2) throw new AssertionError("zero case");
    }
}
