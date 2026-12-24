import org.apache.commons.lang.StringUtils;
import org.apache.commons.lang.ArrayUtils;
import java.util.Base64;
import java.nio.charset.StandardCharsets;
public class OracleGroundingReference {
 static void emit(String id,Object value){
  if(value==null) System.out.println(id+"\tN");
  else if(value instanceof Integer) System.out.println(id+"\tI\t"+value);
  else System.out.println(id+"\tS\t"+Base64.getEncoder().encodeToString(value.toString().getBytes(StandardCharsets.UTF_8)));
 }
 public static void main(String[] args){
    emit("substring-01",StringUtils.substring("redbluegreen",3,7));
    emit("substring-02",StringUtils.substring("archive",-4,-1));
    emit("substring-03",StringUtils.substring("silver",-50,2));
    emit("substring-04",StringUtils.substring("stone",3,80));
    emit("substring-05",StringUtils.substring("marble",5,2));
    emit("substring-06",StringUtils.substring("waves",-2,1));
    emit("substring-07",StringUtils.substring("paper",0,-80));
    emit("substring-08",StringUtils.substring("sun",7,12));
    emit("substring-09",StringUtils.substring("",-3,24));
    emit("substring-10",StringUtils.substring(null,2,5));
    emit("substring-11",StringUtils.substring("map",-2,10));
    emit("substring-12",StringUtils.substring("north",-9,-8));
    emit("leftPad-01",StringUtils.leftPad("cat",8,"ab"));
    emit("leftPad-02",StringUtils.leftPad("map",4,"xyz"));
    emit("leftPad-03",StringUtils.leftPad("road",2,"0"));
    emit("leftPad-04",StringUtils.leftPad("go",5,null));
    emit("leftPad-05",StringUtils.leftPad("ink",6,""));
    emit("leftPad-06",StringUtils.leftPad("",3,"xy"));
    emit("leftPad-07",StringUtils.leftPad(null,8,"0"));
    emit("leftPad-08",StringUtils.leftPad("oak",-2,"z"));
    emit("leftPad-09",StringUtils.leftPad("lamp",4,"--"));
    emit("leftPad-10",StringUtils.leftPad("a",7,"12345"));
    emit("leftPad-11",StringUtils.leftPad("green",8,"*"));
    emit("leftPad-12",StringUtils.leftPad("crate",9,"+-+"));
    emit("join-01",StringUtils.join(new Object[]{"red","blue"},"/"));
    emit("join-02",StringUtils.join(new Object[]{"a",null,"b"},"-"));
    emit("join-03",StringUtils.join(new Object[]{},":"));
    emit("join-04",StringUtils.join((Object[])null,","));
    emit("join-05",StringUtils.join(new Object[]{null,null},"~"));
    emit("join-06",StringUtils.join(new Object[]{"","x",""},"|"));
    emit("join-07",StringUtils.join(new Object[]{"leaf","branch"},null));
    emit("join-08",StringUtils.join(new Object[]{"x","y"},"::"));
    emit("join-09",StringUtils.join(new Object[]{null,"end"}," "));
    emit("join-10",StringUtils.join(new Object[]{"single"},null));
    emit("join-11",StringUtils.join(new Object[]{"alpha","","omega"},"#"));
    emit("join-12",StringUtils.join(new Object[]{"one",null,"three",null},";"));
    emit("indexOf-01",ArrayUtils.indexOf(new int[]{5,7,5,9},5,1));
    emit("indexOf-02",ArrayUtils.indexOf(new int[]{9,4,9},9,2));
    emit("indexOf-03",ArrayUtils.indexOf(new int[]{1,2,3},2,-7));
    emit("indexOf-04",ArrayUtils.indexOf(new int[]{7,1,7},7,3));
    emit("indexOf-05",ArrayUtils.indexOf(new int[]{},3,0));
    emit("indexOf-06",ArrayUtils.indexOf((int[])null,8,0));
    emit("indexOf-07",ArrayUtils.indexOf(new int[]{2,4,6},5,0));
    emit("indexOf-08",ArrayUtils.indexOf(new int[]{0,-2,-2,1},-2,2));
    emit("indexOf-09",ArrayUtils.indexOf(new int[]{8,8,8},8,1));
    emit("indexOf-10",ArrayUtils.indexOf(new int[]{4,6,8},4,1));
    emit("indexOf-11",ArrayUtils.indexOf(new int[]{-9,0,4},-9,-1));
    emit("indexOf-12",ArrayUtils.indexOf(new int[]{10,20,10,20},20,2));
 }
}
