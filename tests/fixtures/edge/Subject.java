package fixture;
public final class Subject {
    static class Parent {}
    static final class Child extends Parent {}
    static final class Other extends Parent {}
    public static Parent merge(boolean choose, Child child, Other other) {
        Parent value;
        if (choose) value = child; else value = other;
        return value;
    }
    public static int choose(int x) {
        if (x > 0) return 1;
        return 2;
    }
}
