import java.util.*;

/** Controlled dependency-tracing fixture, not a general Java dynamic slicer.
 * Each executed statement has an event ID and direct data/control parents.
 * All parents are explicit for this small, audited, pure computation.
 */
public class CheckedCoverageSmoke {
    record Event(String site, List<Integer> parents) {}
    record V<T>(T value,int event) {}
    record Result(V<Integer> amount,V<String> label) {}
    static final Set<String> ROOT = Set.of("rate","subtotal","branch","premiumDiscount","standardDiscount","amount");
    static final Set<String> UNIVERSE = Set.of("rate","subtotal","branch","premiumDiscount","standardDiscount","amount","label");
    static final List<Event> trace = new ArrayList<>();
    static <T> V<T> event(String site,T value,V<?>... inputs) {
        List<Integer> parents=new ArrayList<>();
        for (V<?> input:inputs) parents.add(input.event());
        int id=trace.size();trace.add(new Event(site,List.copyOf(parents)));
        return new V<>(value,id);
    }
    static Result instrumented(int units,boolean premium,String mutant) {
        V<Integer> rate=event("rate",mutant.equals("rate")?11:10);
        V<Integer> subtotal=event("subtotal",units*rate.value(),rate);
        V<Boolean> branch=event("branch",premium);
        V<Integer> discount;
        if(branch.value()) discount=event("premiumDiscount",subtotal.value()/(mutant.equals("premiumDiscount")?4:5),subtotal,branch);
        else discount=event("standardDiscount",mutant.equals("standardDiscount")?1:0,branch);
        V<Integer> amount=event("amount",subtotal.value()+(mutant.equals("amount")?discount.value():-discount.value()),subtotal,discount);
        V<String> label=event("label",mutant.equals("label")?"unknown":premium?"premium":"standard");
        return new Result(amount,label);
    }
    static Object[] original(int units,boolean premium,String mutant) {
        int rate=mutant.equals("rate")?11:10;int subtotal=units*rate;int discount;
        if(premium) discount=subtotal/(mutant.equals("premiumDiscount")?4:5); else discount=mutant.equals("standardDiscount")?1:0;
        return new Object[]{subtotal+(mutant.equals("amount")?discount:-discount),mutant.equals("label")?"unknown":premium?"premium":"standard"};
    }
    static void slice(int id,Set<Integer> visited,Set<String> checked) {
        if(!visited.add(id)) return;
        Event e=trace.get(id);checked.add(e.site());
        for(int p:e.parents()) slice(p,visited,checked);
    }
    static void campaign(boolean strong,String mutant) {
        trace.clear();Set<String> checked=new TreeSet<>();int predicates=0,engaged=0,failures=0;
        for(int units:new int[]{1,3,7})for(boolean premium:new boolean[]{false,true}) {
            Result got=instrumented(units,premium,mutant);Object[] ref=original(units,premium,mutant);
            if(!ref[0].equals(got.amount().value())||!ref[1].equals(got.label().value()))throw new AssertionError("instrumentation parity failed");
            // Both policies execute the same program and input sequence.
            engaged++;predicates++;if(!got.label().value().equals(premium?"premium":"standard"))failures++;
            slice(got.label().event(),new HashSet<>(),checked);
            if(strong){predicates++;if(got.amount().value()!=units*(premium?8:10))failures++;slice(got.amount().event(),new HashSet<>(),checked);}
        }
        Set<String> covered=new TreeSet<>();for(Event e:trace)covered.add(e.site());
        Set<String> rootCovered=new TreeSet<>(covered);rootCovered.retainAll(ROOT);
        Set<String> rootChecked=new TreeSet<>(checked);rootChecked.retainAll(ROOT);
        if(!covered.equals(UNIVERSE) || (mutant.equals("reference") && failures!=0) || rootChecked.size()!=(strong?6:0))throw new AssertionError("fixture expectation failed");
        System.out.printf(Locale.ROOT,"%s,%s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%s%n",mutant,strong?"strong":"weak",6,engaged,predicates,failures,covered.size(),UNIVERSE.size(),checked.size(),rootCovered.size(),ROOT.size(),rootChecked.size(),trace.size(),String.join(";",checked));
    }
    public static void main(String[] args){
        System.out.println("variant,oracle,inputs,engaged,predicates,failures,covered_sites,sites,checked_sites,root_covered,root_sites,root_checked,dynamic_events,checked_names");
        for(String mutant:new String[]{"reference","rate","premiumDiscount","standardDiscount","amount","label"}){campaign(false,mutant);campaign(true,mutant);}
    }
}
