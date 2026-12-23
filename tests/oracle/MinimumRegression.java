import java.util.Arrays;
import org.apache.commons.lang.NumberUtils;
import cfgcov.Recorder;
public class MinimumRegression {
    public static void main(String[] args) {
        String policy=args[0];
        int[][] values={{1,2,3},{1,3,2},{2,1,3},{2,3,1},{3,1,2},{3,2,1},
            {0,0,0},{1,1,2},{2,1,1},{-5,3,-1},{7,-2,4},{Integer.MIN_VALUE,0,Integer.MAX_VALUE}};
        int i=0;
        for(int[] input: values) {
            int a=input[0], b=input[1], c=input[2];
            int actual=NumberUtils.minimum(a,b,c);
            int[] sorted=input.clone();Arrays.sort(sorted);
            boolean semantic=actual==sorted[0];
            boolean observed=policy.equals("exact")?semantic:
                policy.equals("range")?actual>=sorted[0]&&actual<=sorted[2]:
                policy.equals("unobserved")?true:false;
            if(Boolean.getBoolean("metrics.trace")) Recorder.oracle(!policy.equals("unobserved"),observed);
            System.out.println("CASE\t"+(i++)+"\t"+actual+"\t"+observed+"\t"+semantic);
        }
    }
}
